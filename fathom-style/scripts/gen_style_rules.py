#!/usr/bin/env python3
# Copyright (c) 2026 maijun
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""
Generator for the 168 MISRA C++:2023 style rules.

Produces:
  1. Java checker classes in
       fathom-style/src/main/java/org/fathom/style/checks/
     with semantic class names (e.g. ``OctalConstantChecker``,
     ``NoRecursionChecker``) — NOT ``MisraCpp_X_Y_X``. Each
     class extends ``AbstractStyleCheck`` and exposes a
     content-derived rule id (e.g. ``octal-constant``).
  2. A properties file
       fathom-rules/src/main/resources/misra-cpp-2023/
           misra-cpp-2023-rule-mapping.properties
     that maps each semantic id to its MISRA C++:2023
     section id. The mapping is loaded by ``RuleIdMapper``
     and applied externally by
     ``MisraCpp2023StyleRuleSet``.

The rule's source code never encodes the MISRA mapping;
the mapping lives in the config and can be reloaded,
re-ordered, or extended without touching the rule.
"""
import os
import textwrap

# Each row: (semantic_id, semantic_class_name, description, ast_kind)
#
# semantic_id         : stable, content-derived id (e.g. "octal-constant").
#                       Used as the StyleChecker's ruleId.
# semantic_class_name : Java class name (PascalCase, ends in "Checker").
# description         : one-line, human-readable description of the rule.
# ast_kind            : hint for the AST node kind the check cares
#                       about. Drives which visit() method the stub
#                       dispatches.

# The 11 data-flow rules are NOT in this list — they live in
# the DFA module and have their own dedicated checkers
# (e.g. UseAfterFreeChecker, UninitializedReadChecker,
# TaintRuleChecker subclasses).

RULES = [
    # ── 4.0  Language-independent issues ──
    ("unreachable-statement",      "UnreachableStatementChecker",      "unreachable statement after return/throw/break",                              "statement"),
    ("unreachable-code-after-exit","UnreachableCodeAfterExitChecker",  "unreachable code after early exit (return/throw/break/continue/goto)",        "statement"),
    # 0.1.1 — pure AST (overwrite before use, no DFA needed)
    ("unnecessary-local-write",    "UnnecessaryLocalWriteChecker",     "value written to a local but overwritten before any use",                      "statement"),
    ("unnecessary-parameter-write","UnnecessaryParameterWriteChecker",  "value written to a parameter but never subsequently used",                    "declaration"),
    ("dead-code-after-return",     "DeadCodeAfterReturnChecker",       "dead statement after return",                                                  "statement"),
    ("dead-code-after-break",      "DeadCodeAfterBreakChecker",        "dead statement after break",                                                   "statement"),
    ("dead-code-after-continue",   "DeadCodeAfterContinueChecker",     "dead statement after continue",                                                "statement"),
    ("dead-code-after-goto",       "DeadCodeAfterGotoChecker",         "dead statement after goto",                                                    "statement"),
    ("unused-variable",            "UnusedVariableChecker",             "local variable declared but never used",                                       "declaration"),
    # ── 4.1  General principles ──
    ("implementation-defined",     "ImplementationDefinedBehaviourChecker", "use of implementation-defined behaviour",                                "expression"),
    ("unspecified-behaviour",      "UnspecifiedBehaviourChecker",      "use of unspecified behaviour",                                                 "expression"),
    # ── 4.5  Lexical conventions ──
    ("numeric-literal",            "NumericLiteralChecker",            "non-trivial numeric literal embedded in source",                              "literal"),
    ("plain-char-arithmetic",      "PlainCharArithmeticChecker",       "arithmetic on plain char (sign is implementation-defined)",                    "expression"),
    ("signed-unsigned-comparison", "SignedUnsignedComparisonChecker",  "comparison between signed and unsigned types",                                 "expression"),
    ("bitwise-on-signed",          "BitwiseOnSignedChecker",           "bitwise operator on signed type",                                              "expression"),
    ("implicit-conversion-to-bool","ImplicitConversionToBoolChecker",  "implicit conversion to bool",                                                 "expression"),
    ("integer-literal-suffix",     "IntegerLiteralSuffixChecker",      "binary/hex/decimal literal without explicit u/U/l/L suffix",                  "literal"),
    ("long-literal-suffix",        "LongLiteralSuffixChecker",         "long literal without explicit L suffix (use l instead of L)",                 "literal"),
    ("octal-constant",             "OctalConstantChecker",             "octal constant (leading 0)",                                                    "literal"),
    ("multi-char-literal",         "MultiCharLiteralChecker",          "multi-character literal (implementation-defined value)",                       "literal"),
    ("floating-suffix-mixing",     "FloatingSuffixMixingChecker",      "floating literal mixes f/F and l/L suffixes",                                  "literal"),
    ("bare-zero-literal",          "BareZeroLiteralChecker",           "bare 0 literal where the value 0 was probably intended (e.g. null pointer)",    "literal"),
    ("hex-float-literal",          "HexFloatLiteralChecker",           "hexadecimal floating-point literal",                                           "literal"),
    # ── 4.6  Basic concepts ──
    ("c-style-comment",            "CStyleCommentChecker",             "C-style comment (use // or /* ... */ uniformly)",                              "preprocessor"),
    ("global-variable",            "GlobalVariableChecker",            "non-const global variable at namespace scope",                                  "declaration"),
    ("global-function",            "GlobalFunctionChecker",            "non-member function with external linkage",                                    "function"),
    ("extern-c-in-implementation", "ExternCInImplementationChecker",  "extern \"C\" in implementation file (only allowed in headers)",               "declaration"),
    ("nested-class",               "NestedClassChecker",               "class declared inside a class or function",                                    "class"),
    ("anonymous-class",            "AnonymousClassChecker",            "anonymous struct/class (no tag)",                                               "class"),
    ("typedef-redefinition",       "TypedefRedefinitionChecker",       "typedef redefinition",                                                          "declaration"),
    ("using-directive",            "UsingDirectiveChecker",            "using-directive (use using-declaration instead)",                               "namespace"),
    ("anonymous-namespace",        "AnonymousNamespaceChecker",        "anonymous namespace",                                                            "namespace"),
    ("static-at-namespace-scope",  "StaticAtNamespaceScopeChecker",    "static at namespace scope (unnamed namespace is preferred)",                    "declaration"),
    ("using-declaration-in-header","UsingDeclarationInHeaderChecker",  "using-declaration in header file (leaks into includers)",                      "namespace"),
    ("union",                      "UnionChecker",                      "union (use std::variant or similar instead)",                                   "class"),
    ("bit-field",                  "BitFieldChecker",                  "bit-field (portable layout is implementation-defined)",                         "declaration"),
    ("function-style-cast-on-class","FunctionStyleCastOnClassChecker", "function-style cast on class type (use static_cast etc.)",                    "cast"),
    ("reinterpret-cast-to-pointer","ReinterpretCastToPointerChecker",  "reinterpret_cast that produces a pointer",                                     "cast"),
    ("return-local-reference",     "ReturnLocalReferenceChecker",      "function returns a reference to a local variable",                             "declaration"),
    ("return-local-pointer",       "ReturnLocalPointerChecker",        "function returns a pointer to a local variable",                               "declaration"),
    ("initializer-local-reference","InitializerLocalReferenceChecker", "non-const reference bound to a local variable in an initializer",              "declaration"),
    ("register-storage",           "RegisterStorageChecker",           "register storage-class specifier (deprecated)",                                 "declaration"),
    ("friend-declaration",         "FriendDeclarationChecker",         "friend declaration inside a class",                                             "class"),
    # 4.6.1 — pure AST (lock/unlock + global access, no DFA needed)
    ("data-race",                  "DataRaceChecker",                 "non-atomic access to a shared variable outside a critical section",             "expression"),
    # ── 4.7  Standard conversions ──
    ("implicit-narrowing",         "ImplicitNarrowingConversionChecker", "implicit narrowing conversion (e.g. double -> int)",                        "cast"),
    ("implicit-integral",          "ImplicitIntegralConversionChecker", "implicit integral conversion across signed/unsigned boundary",              "cast"),
    ("implicit-floating",          "ImplicitFloatingConversionChecker", "implicit floating conversion (precision loss)",                              "cast"),
    ("implicit-bool",              "ImplicitBoolConversionChecker",    "implicit conversion to bool in condition/return",                               "cast"),
    ("implicit-pointer",           "ImplicitPointerConversionChecker", "implicit pointer conversion (e.g. void* -> T*)",                              "cast"),
    ("implicit-array-decay",       "ImplicitArrayToPointerDecayChecker","implicit array-to-pointer decay in function call",                          "expression"),
    ("static-cast-polymorphic",    "StaticCastOnPolymorphicChecker",   "static_cast on polymorphic class (use dynamic_cast)",                          "cast"),
    ("reinterpret-cast",           "ReinterpretCastChecker",           "reinterpret_cast outside of byte-level reinterpretation",                       "cast"),
    ("const-cast",                 "ConstCastChecker",                 "const_cast (use mutable instead)",                                              "cast"),
    # ── 4.8  Expressions ──
    ("comma-operator",             "CommaOperatorChecker",             "comma operator in expression (use separate statements)",                       "expression"),
    ("assignment-in-condition",    "AssignmentInConditionChecker",     "assignment in if/while/for condition",                                          "expression"),
    ("increment-in-condition",     "IncrementInConditionChecker",      "++ or -- operator in if/while/for condition",                                  "expression"),
    ("c-style-cast",               "CStyleCastChecker",                "C-style cast (use named cast)",                                                "cast"),
    ("reinterpret-cast-pointer",   "ReinterpretCastOnPointerChecker",  "reinterpret_cast between pointer types",                                       "cast"),
    ("const-cast-removal",         "ConstCastRemovalChecker",          "const_cast that removes const qualifier",                                       "cast"),
    ("narrowing-initializer",      "NarrowingInInitializerChecker",    "narrowing conversion in braced initializer",                                    "cast"),
    ("implicit-conversion-cond",   "ImplicitConversionInConditionChecker","implicit conversion in if/while condition",                                "cast"),
    ("implicit-conversion-return", "ImplicitConversionInReturnChecker","implicit conversion in return statement",                                      "cast"),
    ("implicit-conversion-arg",    "ImplicitConversionInArgumentChecker","implicit conversion in function argument",                                   "cast"),
    ("implicit-conversion-overload","ImplicitConversionInOverloadChecker","implicit conversion at overload resolution",                                "cast"),
    ("implicit-conversion-template","ImplicitConversionInTemplateChecker","implicit conversion in template argument deduction",                         "cast"),
    # 8.2.10 — DFA-only (in fathom-dfa)
    ("parameter-shadowing",        "ParameterShadowingChecker",        "local variable shadows a function parameter",                                   "declaration"),
    ("redundant-logical-and",      "RedundantLogicalAndChecker",       "redundant explicit && on bool (use of)",                                         "expression"),
    ("redundant-parentheses",      "RedundantParenthesesChecker",      "redundant parentheses around an expression",                                     "expression"),
    ("pointer-operator-overload",  "PointerOperatorOverloadChecker",   "operator overloading on pointer types",                                        "class"),
    ("logical-operator-overload",  "LogicalOperatorOverloadChecker",   "operator&& or operator|| overloading (short-circuits can't fire)",             "class"),
    ("virtual-call-in-ctor",       "VirtualCallInConstructorChecker",  "virtual function call inside a constructor or destructor",                    "class"),
    ("exception-spec",             "ExceptionSpecChecker",             "dynamic exception specification (throw() clause)",                            "function"),
    ("new-overload",               "NewOverloadChecker",               "operator new overloading",                                                      "class"),
    ("delete-overload",            "DeleteOverloadChecker",            "operator delete overloading",                                                   "class"),
    ("goto-statement",             "GotoStatementChecker",             "goto statement",                                                                "statement"),
    ("multiple-inheritance",       "MultipleInheritanceChecker",       "class inherits from more than one base class",                                  "class"),
    # 8.2.10 — pure AST (no DFA needed)
    ("no-recursion",               "NoRecursionChecker",              "function calls itself (recursion)",                                              "function"),
    # ── 4.9  Statements ──
    ("switch-fallthrough",         "SwitchFallthroughChecker",         "switch case without a break/return/throw at the end (fallthrough)",             "statement"),
    ("empty-switch",               "EmptySwitchChecker",               "switch statement with an empty body",                                           "statement"),
    ("for-init-declaration",       "ForInitDeclarationChecker",        "declaration inside a for-init clause (C++17 init-statement)",                  "statement"),
    ("range-based-for",            "RangeBasedForChecker",             "range-based for in a codebase that targets C++03",                              "statement"),
    ("else-after-return",          "ElseAfterReturnChecker",           "if/else where the if-branch ends with return (redundant else)",                "statement"),
    ("infinite-while",             "InfiniteWhileChecker",             "while (true) without a break inside the body",                                  "statement"),
    ("continue-statement",         "ContinueStatementChecker",         "continue statement",                                                            "statement"),
    ("break-outside-loop",         "BreakOutsideLoopChecker",          "break outside a loop or switch",                                                "statement"),
    ("return-in-void",             "ReturnInVoidFunctionChecker",      "return statement in a void function",                                            "statement"),
    ("break-with-value",           "BreakWithValueChecker",            "break with a value expression in a switch",                                     "statement"),
    # 9.6.5 — pure AST (no DFA needed)
    ("missing-return",             "MissingReturnChecker",             "non-void function does not return a value on every path",                       "function"),
    # ── 4.10  Declarations ──
    ("multiple-declaration",       "MultipleDeclarationChecker",       "multiple declarations in a single statement",                                  "declaration"),
    ("declaration-after-statement","DeclarationAfterStatementChecker", "declaration after a statement in a block",                                       "declaration"),
    ("local-var-hiding",           "LocalVarHidingChecker",            "local declaration hides an outer name",                                         "declaration"),
    ("enum-non-namespace-scope",   "EnumAtNonNamespaceScopeChecker",   "enum declared at non-namespace scope",                                          "declaration"),
    ("unscoped-enum",              "UnscopedEnumChecker",              "unscoped enum (use enum class instead)",                                         "declaration"),
    ("enum-forward-declaration",   "EnumForwardDeclarationChecker",    "enum forward declaration without an explicit underlying type",                  "declaration"),
    ("single-method-class",        "SingleMethodClassChecker",         "class with a single method (use a free function instead)",                      "class"),
    ("virtual-in-final-class",     "VirtualInFinalClassChecker",      "virtual function declared in a final class (use non-virtual + override)",      "class"),
    # ── 4.11  Declarators ──
    ("function-pointer-cast",      "FunctionPointerCastChecker",       "cast between function pointer types",                                           "cast"),
    ("array-to-pointer-cast",      "ArrayToPointerCastChecker",        "cast between array and pointer types",                                          "cast"),
    ("array-decay-in-arg",         "ArrayDecayInArgChecker",           "array decays to pointer in function argument (pass size too)",                  "declaration"),
    # 11.6.2 — DFA-only
    ("nonconst-ref-temporary",     "NonConstRefToTemporaryChecker",    "non-const reference bound to a temporary",                                        "declaration"),
    # ── 4.12  Classes ──
    ("public-data-member",         "PublicDataMemberChecker",          "public non-static data member (use accessors)",                                 "class"),
    ("friend-class-declaration",   "FriendClassDeclarationChecker",    "friend class declaration",                                                       "class"),
    ("mutable-data-member",        "MutableDataMemberChecker",         "mutable data member",                                                            "class"),
    ("protected-data-member",     "ProtectedDataMemberChecker",       "protected data member",                                                          "class"),
    # ── 4.13  Derived classes ──
    ("virtual-base-class",         "VirtualBaseClassChecker",          "virtual base class (diamond inheritance is fragile)",                           "class"),
    ("virtual-dtor-final",        "VirtualDtorInFinalClassChecker",   "virtual destructor in a final class",                                           "class"),
    ("virtual-function-hiding",    "VirtualFunctionHidingChecker",     "derived class hides a virtual function from the base",                          "class"),
    ("override-without-keyword",   "OverrideWithoutKeywordChecker",    "virtual function override without the override keyword",                       "class"),
    ("final-method-non-final",     "FinalMethodInNonFinalClassChecker","final method on a non-final class",                                             "class"),
    ("pmf-comparison-non-nullptr", "PmfComparisonNonNullptrChecker",  "pointer-to-member compared with anything other than nullptr",                 "expression"),
    # ── 4.14  Member access control ──
    ("protected-access",           "ProtectedAccessChecker",           "protected member access (use private + protected accessor)",                    "class"),
    # ── 4.15  Special member functions ──
    ("copy-ctor-without-copy-op",  "CopyCtorWithoutCopyAssignChecker", "user-provided copy constructor without copy assignment",                         "class"),
    ("copy-op-without-copy-ctor",  "CopyAssignWithoutCopyCtorChecker", "user-provided copy assignment without copy constructor",                         "class"),
    ("dtor-non-polymorphic",       "DtorNonPolymorphicChecker",        "destructor in a class without virtual functions",                                "class"),
    ("dtor-union-like",            "DtorUnionLikeChecker",             "destructor in a union-like class",                                               "class"),
    ("throwing-move",              "ThrowingMoveChecker",              "throwing move constructor or move assignment",                                  "class"),
    ("throwing-dtor",              "ThrowingDtorChecker",              "destructor that can throw an exception",                                         "class"),
    ("default-ctor-in-dtor",       "DefaultCtorInDtorChecker",         "default-constructed object used in destructor",                                  "class"),
    ("special-memfn-side-effect",  "SpecialMemfnSideEffectChecker",    "special member function with side effects (ctor/dtor/operator=)",               "class"),
    # ── 4.16  Overloading ──
    ("overload-builtin",           "OverloadBuiltinTypesChecker",      "operator overloading on built-in types",                                         "class"),
    ("conversion-to-bool",         "ConversionToBoolChecker",          "conversion operator to bool (use explicit bool() instead)",                    "class"),
    ("overload-logical",           "OverloadLogicalChecker",           "overload of operator&& or operator||",                                          "class"),
    # ── 4.17  Templates ──
    ("template-specialization",    "TemplateSpecializationChecker",    "template specialization in a different translation unit",                       "class"),
    # ── 4.18  Exception handling ──
    ("new-no-exc-safety",          "NewNoExceptionSafetyChecker",      "raw new without exception safety (use std::nothrow or smart pointer)",         "expression"),
    ("raw-new-in-ctor",            "RawNewInCtorChecker",              "raw new in constructor (leak risk on exception)",                                "expression"),
    ("throw-from-ctor",            "ThrowFromCtorChecker",             "throw statement inside a constructor",                                          "statement"),
    ("throw-from-dtor",            "ThrowFromDtorChecker",             "throw statement inside a destructor (forbidden)",                                "statement"),
    ("throw-from-swap",            "ThrowFromSwapChecker",             "throw statement inside a swap function",                                        "statement"),
    ("dynamic-exception-spec",     "DynamicExceptionSpecChecker",      "dynamic-exception-specification (deprecated)",                                   "function"),
    ("catch-all-no-rethrow",       "CatchAllNoRethrowChecker",         "catch(...) without a rethrow (swallows all exceptions)",                        "statement"),
    ("catch-by-value",             "CatchByValueChecker",              "catch by value (slices the exception object)",                                   "statement"),
    # ── 4.19  Preprocessing directives ──
    ("ifdef-in-implementation",    "IfdefInImplementationChecker",     "#ifdef inside implementation file (portability risk)",                           "preprocessor"),
    ("nested-ifdef",               "NestedIfdefChecker",               "nested #ifdef / #ifndef",                                                        "preprocessor"),
    ("ifndef-directive",           "IfndefDirectiveChecker",           "#ifndef directive (use #pragma once or #ifdef)",                                "preprocessor"),
    ("else-without-endif",         "ElseWithoutEndifChecker",          "#else without a matching #endif",                                                "preprocessor"),
    ("include-c-file",             "IncludeCFileChecker",              "#include of a .c file",                                                          "preprocessor"),
    ("relative-include",           "RelativeIncludeChecker",           "#include with a relative path (use <> or project-relative paths)",              "preprocessor"),
    ("include-in-source",          "IncludeInSourceChecker",           "#include inside a function body (slow, fragile)",                               "preprocessor"),
    ("macro-with-side-effects",    "MacroWithSideEffectsChecker",      "#define with side effects (e.g. MAX(a++, b))",                                   "preprocessor"),
    ("macro-function-side-effect", "MacroFunctionSideEffectChecker",   "#define of a function-like macro that has side effects",                         "preprocessor"),
    ("token-pasting-macro",        "TokenPastingMacroChecker",         "#define that uses token-pasting (##) operator",                                  "preprocessor"),
    ("undef-directive",            "UndefDirectiveChecker",            "#undef directive",                                                               "preprocessor"),
    ("nested-macro-expansion",     "NestedMacroExpansionChecker",      "macro that expands to another macro invocation",                                "preprocessor"),
    ("object-macro-constant",      "ObjectMacroConstantChecker",       "object-like #define for a constant (use constexpr instead)",                    "preprocessor"),
    ("macro-hiding-control-flow",  "MacroHidingControlFlowChecker",    "#define that hides control flow (if/while/for)",                                "preprocessor"),
    ("macro-for-type",             "MacroForTypeChecker",              "#define that defines a type (use typedef/using)",                               "preprocessor"),
    ("pragma-directive",           "PragmaDirectiveChecker",           "#pragma directive",                                                              "preprocessor"),
    # ── 4.21  Language support library ──
    ("new-delete-mismatch",        "NewDeleteMismatchChecker",         "new[] matched with delete (not delete[]), or vice versa",                       "expression"),
    ("new-without-delete",         "NewWithoutDeleteChecker",          "raw new without matching delete (use smart pointer)",                          "expression"),
    ("new-in-loop",                "NewInLoopChecker",                 "raw new inside a loop (use std::vector / reserve)",                             "expression"),
    ("global-new-delete",          "GlobalNewDeleteChecker",           "overloaded global operator new / operator delete",                              "expression"),
    ("c-library-mixed",            "CLibraryMixedChecker",             "C library function called from C++ code that mixes C and C++",                  "expression"),
    ("exit-call",                  "ExitCallChecker",                  "call to std::exit / exit",                                                       "expression"),
    ("abort-call",                 "AbortCallChecker",                 "call to std::abort / abort",                                                     "expression"),
    ("getenv-call",                "GetenvCallChecker",                "call to std::getenv / getenv (non-deterministic)",                              "expression"),
    ("system-call",                "SystemCallChecker",                "call to std::system / system (command injection risk)",                        "expression"),
    ("atof-call",                  "AtofCallChecker",                  "call to std::atof / atof (no error reporting)",                                   "expression"),
    ("atoi-family-call",           "AtoiFamilyCallChecker",            "call to atoi / atol / atoll (no error reporting)",                              "expression"),
    ("strtok-call",                "StrtokCallChecker",                "call to strtok (not thread-safe)",                                              "expression"),
    # ── 4.22  Diagnostics library ──
    ("errno-direct-access",        "ErrnoDirectAccessChecker",         "direct access to errno (not thread-safe)",                                       "expression"),
    ("assert-side-effects",        "AssertSideEffectsChecker",         "assert macro with arguments that have side effects",                            "expression"),
    # ── 4.23  General utilities library ──
    ("auto-ptr",                   "AutoPtrChecker",                   "use of std::auto_ptr (removed in C++17)",                                        "declaration"),
    # ── 4.24  Strings library ──
    ("cstring-in-std-string",      "CStringInStdStringChecker",        "C string passed to a function expecting std::string",                           "expression"),
    ("string-c-str-modify",        "StringCStrModifyChecker",          "modification of std::string through c_str()",                                   "expression"),
    # ── 4.25  Localization library ──
    ("setlocale-multithreaded",    "SetlocaleMultithreadedChecker",    "setlocale called in a multi-threaded program",                                  "expression"),
    ("localeconv-call",            "LocaleconvCallChecker",            "call to std::localeconv / localeconv (global state)",                          "expression"),
    # 25.5.3 — pure AST (ctime pointer reuse, no DFA needed)
    ("ctime-pointer-reuse",        "CtimePointerReuseChecker",        "static-buffer pointer used after a subsequent call",                            "expression"),
    # 25.5.3 — DFA-only
    # ── 4.26  Containers library ──
    ("vector-bool",                "VectorBoolChecker",                "use of std::vector<bool> (use std::bitset or deque<bool>)",                     "declaration"),
    # ── 4.28  Algorithms library ──
    ("mutating-overlapping-range", "MutatingOverlappingRangeChecker",  "mutating algorithm called with overlapping source and destination ranges",       "expression"),
    ("predicated-find",            "PredicatedFindChecker",            "find / find_if with a custom predicate (consider ranges)",                      "expression"),
    ("predicated-count",           "PredicatedCountChecker",           "count / count_if with a custom predicate (consider ranges)",                     "expression"),
    # 28.6.3 — pure AST (use after std::move, no DFA needed)
    ("moved-from-state",           "MovedFromStateChecker",           "object used while in a potentially moved-from state",                          "expression"),
    # 28.6.3 — DFA-only
    ("predicated-foreach",         "PredicatedForeachChecker",         "for_each with a custom predicate (consider ranges)",                             "expression"),
    # ── 4.30  I/O library ──
    ("cstdio-mixed",               "CStdioMixedChecker",               "C stdio function (printf/scanf/fopen) used in code that mixes C and C++ I/O",    "expression"),
    # 30.0.2 — pure AST (stream read/write + seekg, no DFA needed)
    ("fstream-positioning",        "FstreamPositioningChecker",        "read/write operation on a stream not separated by a positioning call",          "expression"),
]

assert len(RULES) == 175, f"expected 175 rules, got {len(RULES)}"


# MISRA C++:2023 id -> semantic id (for the reverse direction)
MISRA_TO_SEMANTIC = {
    "0.0.1":  "unreachable-statement",
    "0.0.2":  "unreachable-code-after-exit",
    "0.1.1":  "unnecessary-local-write",  # pure AST
    "0.1.2":  "unnecessary-parameter-write",
    "0.2.1":  "dead-code-after-return",
    "0.2.2":  "dead-code-after-break",
    "0.2.3":  "dead-code-after-continue",
    "0.2.4":  "dead-code-after-goto",
    "0.3.1":  "unused-variable",
    "0.3.2":  None,  # DFA-only
    "4.1.1":  "implementation-defined",
    "4.1.2":  "unspecified-behaviour",
    "4.1.3":  None,  # DFA-only
    "4.6.1":  "data-race",  # pure AST
    "5.0.1":  "numeric-literal",
    "5.7.1":  "plain-char-arithmetic",
    "5.7.2":  "signed-unsigned-comparison",
    "5.7.3":  "bitwise-on-signed",
    "5.10.1": "implicit-conversion-to-bool",
    "5.13.1": "integer-literal-suffix",
    "5.13.2": "long-literal-suffix",
    "5.13.3": "octal-constant",
    "5.13.4": "multi-char-literal",
    "5.13.5": "floating-suffix-mixing",
    "5.13.6": "bare-zero-literal",
    "5.13.7": "hex-float-literal",
    "6.0.1":  "c-style-comment",
    "6.0.2":  "global-variable",
    "6.0.3":  "global-function",
    "6.0.4":  "extern-c-in-implementation",
    "6.2.1":  "nested-class",
    "6.2.2":  "anonymous-class",
    "6.2.3":  "typedef-redefinition",
    "6.2.4":  "using-directive",
    "6.4.1":  "anonymous-namespace",
    "6.4.2":  "static-at-namespace-scope",
    "6.4.3":  "using-declaration-in-header",
    "6.5.1":  "union",
    "6.5.2":  "bit-field",
    "6.7.1":  "function-style-cast-on-class",
    "6.7.2":  "reinterpret-cast-to-pointer",
    "6.8.1":  None,  # DFA-only
    "6.8.2":  "return-local-reference",
    "6.8.3":  "return-local-pointer",
    "6.8.4":  "initializer-local-reference",
    "6.9.1":  "register-storage",
    "6.9.2":  "friend-declaration",
    "7.0.1":  "implicit-narrowing",
    "7.0.2":  "implicit-integral",
    "7.0.3":  "implicit-floating",
    "7.0.4":  "implicit-bool",
    "7.0.5":  "implicit-pointer",
    "7.0.6":  "implicit-array-decay",
    "7.11.1": "static-cast-polymorphic",
    "7.11.2": "reinterpret-cast",
    "7.11.3": "const-cast",
    "8.0.1":  "comma-operator",
    "8.1.1":  "assignment-in-condition",
    "8.1.2":  "increment-in-condition",
    "8.2.1":  "c-style-cast",
    "8.2.2":  "reinterpret-cast-pointer",
    "8.2.3":  "const-cast-removal",
    "8.2.4":  "narrowing-initializer",
    "8.2.5":  "implicit-conversion-cond",
    "8.2.6":  "implicit-conversion-return",
    "8.2.7":  "implicit-conversion-arg",
    "8.2.8":  "implicit-conversion-overload",
    "8.2.9":  "implicit-conversion-template",
    "8.2.10": "no-recursion",  # pure AST
    "8.2.11": "parameter-shadowing",
    "8.3.1":  "redundant-logical-and",
    "8.3.2":  "redundant-parentheses",
    "8.7.1":  "pointer-operator-overload",
    "8.7.2":  "logical-operator-overload",
    "8.9.1":  "virtual-call-in-ctor",
    "8.14.1": "exception-spec",
    "8.18.1": "new-overload",
    "8.18.2": "delete-overload",
    "8.19.1": "goto-statement",
    "8.20.1": "multiple-inheritance",
    "9.2.1":  "switch-fallthrough",
    "9.3.1":  "empty-switch",
    "9.4.1":  "for-init-declaration",
    "9.4.2":  "range-based-for",
    "9.5.1":  "else-after-return",
    "9.5.2":  "infinite-while",
    "9.6.1":  "continue-statement",
    "9.6.2":  "break-outside-loop",
    "9.6.3":  "return-in-void",
    "9.6.4":  "break-with-value",
    "9.6.5":  "missing-return",  # pure AST
    "10.0.1": "multiple-declaration",
    "10.1.1": "declaration-after-statement",
    "10.1.2": "local-var-hiding",
    "10.2.1": "enum-non-namespace-scope",
    "10.2.2": "unscoped-enum",
    "10.2.3": "enum-forward-declaration",
    "10.3.1": "single-method-class",
    "10.4.1": "virtual-in-final-class",
    "11.3.1": "function-pointer-cast",
    "11.3.2": "array-to-pointer-cast",
    "11.6.1": "array-decay-in-arg",
    "11.6.2": None,  # DFA-only
    "11.6.3": "nonconst-ref-temporary",
    "12.2.1": "public-data-member",
    "12.2.2": "friend-class-declaration",
    "12.2.3": "mutable-data-member",
    "12.3.1": "protected-data-member",
    "13.1.1": "virtual-base-class",
    "13.1.2": "virtual-dtor-final",
    "13.3.1": "virtual-function-hiding",
    "13.3.2": "override-without-keyword",
    "13.3.3": "final-method-non-final",
    "13.3.4": "pmf-comparison-non-nullptr",
    "14.1.1": "protected-access",
    "15.0.1": "copy-ctor-without-copy-op",
    "15.0.2": "copy-op-without-copy-ctor",
    "15.1.1": "dtor-non-polymorphic",
    "15.1.2": "dtor-union-like",
    "15.1.3": "throwing-move",
    "15.1.4": "throwing-dtor",
    "15.1.5": "default-ctor-in-dtor",
    "15.8.1": "special-memfn-side-effect",
    "16.5.1": "overload-builtin",
    "16.5.2": "conversion-to-bool",
    "16.6.1": "overload-logical",
    "17.8.1": "template-specialization",
    "18.1.1": "new-no-exc-safety",
    "18.1.2": "raw-new-in-ctor",
    "18.3.1": "throw-from-ctor",
    "18.3.2": "throw-from-dtor",
    "18.3.3": "throw-from-swap",
    "18.4.1": "dynamic-exception-spec",
    "18.5.1": "catch-all-no-rethrow",
    "18.5.2": "catch-by-value",
    "19.0.1": "ifdef-in-implementation",
    "19.0.2": "nested-ifdef",
    "19.0.3": "ifndef-directive",
    "19.0.4": "else-without-endif",
    "19.1.1": "include-c-file",
    "19.1.2": "relative-include",
    "19.1.3": "include-in-source",
    "19.2.1": "macro-with-side-effects",
    "19.2.2": "macro-function-side-effect",
    "19.2.3": "token-pasting-macro",
    "19.3.1": "undef-directive",
    "19.3.2": "nested-macro-expansion",
    "19.3.3": "object-macro-constant",
    "19.3.4": "macro-hiding-control-flow",
    "19.3.5": "macro-for-type",
    "19.6.1": "pragma-directive",
    "21.2.1": "new-delete-mismatch",
    "21.2.2": "new-without-delete",
    "21.2.3": "new-in-loop",
    "21.2.4": "global-new-delete",
    "21.6.1": "c-library-mixed",
    "21.6.2": "exit-call",
    "21.6.3": "abort-call",
    "21.6.4": "getenv-call",
    "21.6.5": "system-call",
    "21.10.1":"atof-call",
    "21.10.2":"atoi-family-call",
    "21.10.3":"strtok-call",
    "22.3.1": "errno-direct-access",
    "22.4.1": "assert-side-effects",
    "23.11.1":"auto-ptr",
    "24.5.1": "cstring-in-std-string",
    "24.5.2": "string-c-str-modify",
    "25.5.1": "setlocale-multithreaded",
    "25.5.2": "localeconv-call",
    "25.5.3": "ctime-pointer-reuse",  # pure AST
    "26.3.1": "vector-bool",
    "28.3.1": "mutating-overlapping-range",
    "28.6.1": "predicated-find",
    "28.6.2": "predicated-count",
    "28.6.3": "moved-from-state",  # pure AST
    "28.6.4": "predicated-foreach",
    # 30.0.1 is the clause about the C input/output functions, and it is
    # implemented by the rule that reports those functions. The rule that
    # reports a translation unit that mixes the two interfaces does not
    # decide the clause: the mixing is a property of the whole file.
    "30.0.1": "stdio-used",
    "30.0.2": "fstream-positioning",  # pure AST
}


def visitor_visit_method(kind: str) -> str:
    return {
        "statement":     "visit(IASTStatement node)",
        "declaration":   "visit(IASTDeclaration node)",
        "expression":    "visit(IASTExpression node)",
        "function":      "visit(IASTDeclaration node)",
        "class":         "visit(IASTDeclSpecifier node)",
        "cast":          "visit(IASTExpression node)",
        "literal":       "visit(IASTExpression node)",
        "namespace":     "visit(ICPPASTNamespaceDefinition node)",
        "preprocessor":  None,  # handled via getAllPreprocessorStatements
    }.get(kind, "visit(IASTNode node)")


def imports_for_kind(kind: str) -> str:
    base = "import org.eclipse.cdt.core.dom.ast.ASTVisitor;\n" \
           "import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;\n" \
           "import org.fathom.dfa.verify.FindingReporter;\n"
    extras = {
        "statement":   "import org.eclipse.cdt.core.dom.ast.IASTStatement;\n",
        "declaration": "import org.eclipse.cdt.core.dom.ast.IASTDeclaration;\n",
        "expression":  "import org.eclipse.cdt.core.dom.ast.IASTExpression;\n",
        "function":    "import org.eclipse.cdt.core.dom.ast.IASTDeclaration;\n" \
                       "import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;\n",
        "class":       "import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;\n",
        "cast":        "import org.eclipse.cdt.core.dom.ast.IASTExpression;\n" \
                       "import org.eclipse.cdt.core.dom.ast.IASTCastExpression;\n",
        "literal":     "import org.eclipse.cdt.core.dom.ast.IASTExpression;\n" \
                       "import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;\n",
        "namespace":   "import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNamespaceDefinition;\n",
        "preprocessor":"import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;\n",
    }
    return base + extras.get(kind, "")


def escape_java_string(s: str) -> str:
    """Escape a string for safe inclusion in a Java source
    literal. Strips characters that would terminate the
    string early or be interpreted as a comment start."""
    s = s.replace("\\", "\\\\")  # backslash first
    s = s.replace('"', '\\"')     # double-quote
    s = s.replace("\n", " ")      # no newlines in a single-line description
    s = s.replace("/*", "/ *")    # avoid comment-start
    s = s.replace("*/", "* /")
    return s


def generate_checker(semantic_id: str, class_name: str, description: str, kind: str) -> str:
    description_j = escape_java_string(description)
    # The generated classes live in org.fathom.style.checks
    # so AbstractStyleCheck must be referenced by its FQN.
    base_class = "org.fathom.style.AbstractStyleCheck"
    if kind == "preprocessor":
        body = textwrap.dedent(f'''\
            for (IASTPreprocessorStatement pps : tu.getAllPreprocessorStatements()) {{
                // TODO: tighten the condition for the specific rule.
                flag(reporter, pps, "{description_j}");
            }}
            ''')
        return textwrap.dedent(f'''\
            package org.fathom.style.checks;

            {imports_for_kind(kind)}
            /**
             * Content-derived rule id: "{semantic_id}".
             *
             * <p>Detects: {description_j}.</p>
             *
             * <p>This is a stub implementation that emits a
             * finding for every preprocessor statement.
             * Production rules should narrow the check by
             * inspecting the statement kind (e.g. only
             * IASTPreprocessorIfStatement).</p>
             */
            public final class {class_name} extends {base_class} {{

                public {class_name}() {{
                    super("{semantic_id}", "{description_j}");
                }}

                @Override
                protected void checkImpl(IASTTranslationUnit tu,
                                         FindingReporter reporter) {{
                    {body}    }}
            }}
            ''')
    visit_method = visitor_visit_method(kind)
    if kind == "cast":
        body = textwrap.dedent(f'''\
                if (!(node instanceof IASTCastExpression)) {{
                    return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
                }}
                IASTCastExpression cast = (IASTCastExpression) node;
                // TODO: tighten the condition for the specific rule.
                flag(reporter, cast, "{description_j}");
                return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
            ''')
    elif kind == "literal":
        body = textwrap.dedent(f'''\
                if (!(node instanceof IASTLiteralExpression)) {{
                    return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
                }}
                IASTLiteralExpression lit = (IASTLiteralExpression) node;
                // TODO: tighten the condition for the specific rule.
                flag(reporter, lit, "{description_j}");
                return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
            ''')
    elif kind == "function":
        body = textwrap.dedent(f'''\
                if (!(node instanceof IASTFunctionDefinition)) {{
                    return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
                }}
                IASTFunctionDefinition fn = (IASTFunctionDefinition) node;
                // TODO: tighten the condition for the specific rule.
                flag(reporter, fn, "{description_j}");
                return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
            ''')
    else:
        body = textwrap.dedent(f'''\
                // TODO: tighten the condition for the specific rule.
                flag(reporter, node, "{description_j}");
                return org.eclipse.cdt.core.dom.ast.ASTVisitor.PROCESS_CONTINUE;
            ''')
    return textwrap.dedent(f'''\
        package org.fathom.style.checks;

        {imports_for_kind(kind)}
        /**
         * Content-derived rule id: "{semantic_id}".
         *
         * <p>Detects: {description_j}.</p>
         *
         * <p>This is a stub implementation that emits a
         * finding for every AST node of the relevant kind.
         * Production rules should narrow the check by
         * inspecting node-specific properties (e.g. an
         * octal-constant rule would only flag integer
         * literals whose raw signature starts with
         * "0" and is not followed by "x").</p>
         */
        public final class {class_name} extends {base_class} {{

            public {class_name}() {{
                super("{semantic_id}", "{description_j}");
            }}

            @Override
            protected void checkImpl(IASTTranslationUnit tu,
                                     FindingReporter reporter) {{
                tu.accept(new ASTVisitor() {{
                    {{
                        shouldVisitStatements = {str(kind == "statement").lower()};
                        shouldVisitDeclarations = {str(kind in ("declaration", "function")).lower()};
                        shouldVisitExpressions = {str(kind in ("expression", "literal", "cast")).lower()};
                        shouldVisitNamespaces = {str(kind == "namespace").lower()};
                        shouldVisitDeclSpecifiers = {str(kind == "class").lower()};
                    }}
                    @Override
                    public int {visit_method} {{
                        {body}    }}
                }});
            }}
        }}
        ''')


def write_java_files(out_dir: str) -> list:
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for semantic_id, class_name, description, kind in RULES:
        path = os.path.join(out_dir, class_name + ".java")
        with open(path, "w", encoding="utf-8") as f:
            f.write(generate_checker(semantic_id, class_name, description, kind))
        written.append(path)
    return written


def write_mapping_file(path: str) -> None:
    lines = [
        "#",
        "# MISRA C++:2023 rule mapping.",
        "#",
        "# Maps each content-derived rule id (the canonical id of",
        "# a StyleChecker subclass in org.fathom.style.checks) to",
        "# the corresponding MISRA C++:2023 section id.",
        "#",
        "# Format: <semantic-id> = <misra-id>[, <misra-id>...]",
        "# Example: octal-constant = MisraCpp_5_13_3",
        "#",
        "# Lines starting with '#' are comments. The mapping is",
        "# loaded by org.fathom.rules.RuleIdMapper and applied",
        "# externally by MisraCpp2023StyleRuleSet — the rule's",
        "# source code never references the MISRA id directly.",
        "#",
    ]
    sections = [
        ("4.0", "Language-independent issues"),
        ("4.4", "General principles"),
        ("4.5", "Lexical conventions"),
        ("4.6", "Basic concepts"),
        ("4.7", "Standard conversions"),
        ("4.8", "Expressions"),
        ("4.9", "Statements"),
        ("4.10", "Declarations"),
        ("4.11", "Declarators"),
        ("4.12", "Classes"),
        ("4.13", "Derived classes"),
        ("4.14", "Member access control"),
        ("4.15", "Special member functions"),
        ("4.16", "Overloading"),
        ("4.17", "Templates"),
        ("4.18", "Exception handling"),
        ("4.19", "Preprocessing directives"),
        ("4.21", "Language support library"),
        ("4.22", "Diagnostics library"),
        ("4.23", "General utilities library"),
        ("4.24", "Strings library"),
        ("4.25", "Localization library"),
        ("4.26", "Containers library"),
        ("4.28", "Algorithms library"),
        ("4.30", "I/O library"),
    ]
    # Build per-section lists, in declaration order.
    # A rule "X.Y.Z" maps to design-doc section "4.Y" except
    # for the special case where 4.1.x rules live in section 4.4.
    by_section: dict = {}
    for misra_id, semantic_id in MISRA_TO_SEMANTIC.items():
        if semantic_id is None:
            continue  # DFA-only
        parts = misra_id.split(".")
        if parts[0] == "0":
            section = "4.0"
        elif parts[0] == "4" and parts[1] == "1":
            section = "4.4"
        else:
            section = "4." + parts[0]
        by_section.setdefault(section, []).append((misra_id, semantic_id))
    for section, title in sections:
        lines.append("")
        lines.append(f"# Section {section}  {title}")
        entries = by_section.get(section, [])
        for misra_id, semantic_id in entries:
            misra_full = "MisraCpp_" + misra_id.replace(".", "_")
            lines.append(f"{semantic_id} = {misra_full}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main():
    java_out = r"D:\work\workspace\idea\engine\Fathom\fathom-style\src\main\java\org\fathom\cxx\style\checks"
    mapping_out = r"D:\work\workspace\idea\engine\Fathom\fathom-rules\src\main\resources\misra-cpp-2023\misra-cpp-2023-rule-mapping.properties"
    written = write_java_files(java_out)
    print(f"generated {len(written)} checker files in {java_out}")
    write_mapping_file(mapping_out)
    print(f"wrote mapping file to {mapping_out}")


if __name__ == "__main__":
    main()
