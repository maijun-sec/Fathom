# AST → IR Business Rules

> How every Eclipse CDT AST node family is lowered to TAC IR.
> The translator is split per family: each AST node kind maps to one sealed
> `TacInstruction` record (or a small idiom). Dispatch lives in
> `TacBuilder` and the per-family translator classes.

## Architecture

```
IASTTranslationUnit
  └─ TacBuilder.build()
        ├─ TacBuilderContext         (shared mutable state: SSA versions, labels)
        ├─ ExpressionTranslator      (IASTExpression subclasses)
        ├─ StatementTranslator       (IASTStatement subclasses)
        ├─ DeclarationTranslator     (IASTDeclaration subclasses)
        │    ├─ DeclSpecTranslator    (IASTDeclSpecifier subclasses)
        │    ├─ DeclaratorTranslator  (IASTDeclarator subclasses)
        │    └─ InitializerTranslator (IASTInitializer subclasses)
        └─ Mem2Reg                    (post-build alloca→SSA promotion)
```

Per-family dispatch lives in `translate(IASTNode)` of each translator;
unknown nodes emit a `Comment` describing the type and a dummy const.

## 1. Declarations

| AST node                                    | TAC rule                                                                       |
|---------------------------------------------|--------------------------------------------------------------------------------|
| `CPPASTTranslationUnit` / `CASTTranslationUnit` | One `TacFunction` per `IASTFunctionDefinition`; one `GlobalVariable` per file-scope variable. |
| `CPPASTFunctionDefinition` / `CASTFunctionDefinition` | New `TacFunction`; entry block `"entry"`; body lowered statement-by-statement. |
| `CPPASTTemplateDeclaration`                 | Lower inner declaration; emit `Comment("// template …")`.                       |
| `CPPASTNamespaceDefinition`                 | Flatten — descend into child declarations.                                      |
| `CPPASTNamespaceAlias`                      | `Comment` only — aliases erased.                                                 |
| `CPPASTUsingDirective` / `CPPASTUsingDeclaration` | `Comment` only.                                                            |
| `CPPASTStaticAssertionDeclaration`          | `Comment` only.                                                                  |
| `CPPASTExplicitTemplateInstantiation`      | `Comment` only.                                                                  |
| `CPPASTSimpleDeclaration`                   | Per declarator: `Alloca` for the slot (if local) + initialiser.                  |
| `CPPASTVisibilityLabel`                     | No-op.                                                                           |
| `ICPPASTStructuredBindingDeclaration`       | Lower each binding as a fresh variable.                                          |
| `ICPPASTAliasDeclaration`                   | `Comment` only — alias erased.                                                    |

### 1.1 Decl specifiers

| AST node                          | TAC rule                                       |
|-----------------------------------|-------------------------------------------------|
| `CPPASTCompositeTypeSpecifier`    | Build a `TacType.Struct` / `Union`.             |
| `CPPASTElaboratedTypeSpecifier`   | `Comment` only.                                 |
| `CPPASTEnumerationSpecifier`      | Enumerator → `Assign` (constant int).          |
| `CPPASTSimpleDeclSpecifier`       | Map `IBasicType` → `TacType.Primitive`.         |
| `CPPASTNamedTypeSpecifier`        | Look up by name → `TacType.Qualified` of result.|
| `CPPASTDecltypeSpecifier`         | Use `decltype` operand type as `TacType`.       |

### 1.2 Declarators

| AST node | TAC rule |
|----------|----------|
| `CPPASTDeclarator` | Identity — SimpleDeclaration loop handles it. |
| `CPPASTArrayDeclarator` | Type = `Array(elem, length)`; allocation is deferred to `new`/`Alloc`. |
| `CPPASTFunctionDeclarator` | Consumed by `IASTFunctionDefinition`. |
| `CPPASTPointer` / `CPPASTReferenceOperator` / `CPPASTPointerToMember` | Wrap type in `Pointer` / `Reference` / `MemberPointer`. |
| `CPPASTVirtSpecifier` | `Comment` only. |
| `CPPASTFieldDeclarator` | Same as `CPPASTDeclarator`. |

### 1.3 Initialisers

| AST node | TAC rule |
|----------|----------|
| `IASTEqualsInitializer` | Lower RHS; `Store` into local / `initializer` field in `GlobalVariable`. |
| `IASTInitializerList`     | Per-element `InsertValue` or per-slot `Assign` for arrays. |
| `IASTConstructorInitializer` | `Call` to the type's constructor (mangled). |
| `ICPPASTDesignatedInitializer` | `InsertValue` chain with each `.field` designator. |

## 2. Statements

| AST node | TAC rule |
|----------|----------|
| `CPPASTCompoundStatement` | Sequential; new block if previous is unterminated. |
| `CPPASTDeclarationStatement` | Delegate to `DeclarationTranslator`. |
| `CPPASTExpressionStatement` | Lower expression for side-effects; emit `Nop`. |
| `CPPASTNullStatement` | `Nop`. |
| `CPPASTIfStatement` | `Branch` to `L_then` / `L_else` / `L_merge`; `Phi` if a source var was assigned in both arms. |
| `CPPASTSwitchStatement` | Lower scrutinee; collect cases; emit LLVM-style `Switch` (B-C1) at dispatch label. |
| `CPPASTCaseStatement` | `sealCurrentBlock(caseLabel)`; lower body. |
| `CPPASTDefaultStatement` | `sealCurrentBlock(defaultLabel)`; lower body. |
| `CPPASTForStatement` | Init in pre-header; test in loop header; step before back-edge. |
| `CPPASTRangeBasedForStatement` | Init iterator; test "iterator != range.end()"; step advance. |
| `CPPASTWhileStatement` | `Goto` test; `Branch` to body / exit; back-edge `Goto` test. |
| `CPPASTDoStatement` | Body first; then test block; `Branch` to body / exit. |
| `CPPASTReturnStatement` | `Return(value?)`; seal current block. |
| `CPPASTBreakStatement` | `Goto currentBreakLabel`. |
| `CPPASTContinueStatement` | `Goto currentContinueLabel`. |
| `CPPASTGotoStatement` | `Goto(name)`. |
| `CPPASTLabelStatement` | New block with label; emit `Goto(name)` if previous block open. |
| `CPPASTTryBlockStatement` | Body = straight-line; catch arms = `LandingPad`+body; `try_after` block; emit `Comment("exception edges omitted")` as fallback. |
| `CPPASTCatchHandler` | Consumed by try-block. |

## 3. Expressions

| AST node | TAC rule |
|----------|----------|
| `CPPASTIdExpression` | `currentVersion(name, type)`. |
| `CPPASTLiteralExpression` | `TacConst` with parsed literal (int / float / string / char / bool / nullptr / this). |
| `CPPASTBinaryExpression` | Lower L, R; `BinaryOp(op, L, R)`. Short-circuit `&&`/`\|\|` get a `Comment`. |
| `CPPASTUnaryExpression` | Lower operand; `UnaryOp(op)`. Specials: `*x`→`Load`, `&x`→`TacConst("&"+name,type)` (placeholder), `++/--`→`BinaryOp+Assign`, `sizeof`/`alignof`→`TacConst(0L)`, `typeid`→`TacConst("typeid(...)")`. |
| `CPPASTConditionalExpression` | `Branch` to true/false labels; merge with `Phi`. |
| `CPPASTCastExpression` | Lower operand; `Cast(targetType, operand)`. |
| `CPPASTFieldReference` | Lower receiver; `ExtractValue(dst, base, [0])` with `Comment("field <name>")` (B-M4 placeholder). |
| `CPPASTFunctionCallExpression` | Lower callee + args; `Call(dst, fn, args)`. |
| `CPPASTArraySubscriptExpression` | Lower base, index; `GetElementPtr + Load` (B-M5). |
| `CPPASTNewExpression` | Strip struct/class/union prefix from type name; `Alloc(dst, typeName, args)`. |
| `CPPASTDeleteExpression` | `Free(operand)`. |
| `CPPASTLambdaExpression` | `TacConst("lambda#" + nanos)` placeholder. |
| `CPPASTFoldExpression` | Walk children; chain `BinaryOp(PLUS)` (operator unknown). |
| `CPPASTPackExpansionExpression` | Lower pattern once; `Assign`. |
| `CPPASTSimpleTypeConstructorExpression` | `Call` with type name as function. |
| `IASTExpressionList` | Lower each; return last. |
| `IASTTypeIdExpression` | `TacConst("typeid")`. |

## 4. Exception flow (B-C2, B-C3, B-C4)

* `throw expr` → `Invoke(__cxa_throw, …, normal=after, unwind=lp_label)`.
* `try { … } catch (T e) { … }` → try body is straight-line; each catch arm
  starts with `LandingPad(target, [CatchClause(T, handler)])`; catch-all
  `catch (...)` → `CatchClause(null, handler)`.
* `throw;` (rethrow) → `Resume`.
* `TacFunction.exceptionSuccessors` and `TacBasicBlock` `predecessors`
  carry the unwind edge.

## 5. Atomics (B-A1, B-A2)

* `_Atomic T` reads/writes → `AtomicLoad` / `AtomicStore` with default
  memory order `SEQ_CST`.
* `__atomic_fetch_add(&x, n)` etc. → `AtomicRMW(RMWOp.ADD, …)`.
* `__atomic_compare_exchange_n` → `AtomicCmpXchg`.
* `atomic_thread_fence(order)` → `Fence(order)`.

## 6. Variadic (B-V1, B-V2, B-V3)

* `va_start(ap, last)` → `VAStart(ap)`.
* `va_arg(ap, T)` → `VAArg(dst, ap, T)`.
* `va_end(ap)` → `VAEnd(ap)`.
* `printf(fmt, …)` → `VariadicCall(dst, printf, fixedArgs=[fmt], varArgs=[…])`.
* Function with `...` → `TacFunction.isVariadic = true`.

## 7. Globals & linkage (B-G1, B-G2, B-G3)

* File-scope `static int g = 1;` → `GlobalVariable(INTERNAL, init=1)`.
* `extern int g;` → `GlobalVariable(EXTERNAL, init=null)`.
* `thread_local int t;` → `GlobalVariable(THREAD_LOCAL)`.
* `TacFunction.linkage` carries `static`/`inline`/`extern "C"` flags.

## 8. Memory model

* `int x;` (local) → `Alloca(x_slot, INT, "x", 4)`.
* `int x = 5;` → `Alloca` + `Store(5, x_slot)`.
* `int* p = &x;` → `Store(x_slot, p_slot)` (after Alloca for p).
* `arr[i]` → `GetElementPtr(arr_slot, [i])` + `Load`/`Store`.
* `obj.field` → `ExtractValue/InsertValue` with field index (placeholder `[0]`).
* After each function: `Mem2Reg.run(fn)` promotes trivial allocas to SSA.

## 9. Name mangling (B-X1)

* C++ overloaded function / method / ctor / dtor / operator → mangled symbol
  via `Mangler.ItaniumABI.encode(...)`.
* Reserved for v1 follow-up; v1 emits the raw method/function name as a
  `Call` callee placeholder.

## 10. Virtual dispatch (B-X2)

* `Base* b = &d; b->f();` → `VirtualCall(dst, b, vtableIndex, args)` which lowers
  to: `t = Load(b)`; `vptr = Load(t + vtableOffset)`; `fn = Load(vptr + idx*8)`;
  `Call(dst, fn, args)`.
* Reserved for v1 follow-up; v1 emits a `Comment("virtual call")` placeholder
  with a plain `Call`.

## 11. SSA construction & promotion

* `TacBuilderContext.currentVersion(name, type)` returns the latest SSA version.
* `TacBuilderContext.freshVersion(name, type)` allocates a new version (with
  scope tracking for rollback).
* `Mem2Reg` (post-build) replaces trivial `Alloca→Load→Store` patterns with
  direct SSA propagation, then drops the `Alloca`.

## 12. Phi nodes

* `recordPhiSource(mergeLabel, name, source)` queues `(predecessor, source)` pairs.
* At the merge block open, `consumePhisFor(mergeLabel)` emits the `Phi` instructions.