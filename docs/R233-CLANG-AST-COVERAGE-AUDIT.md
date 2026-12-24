# C/C++ AST coverage audit — `fathom-clang` frontend

Audit date: 2026-12-08. Read-only audit; the only file written is this report.

## 0. Scope, method, evidence base

**Question.** Which libclang AST constructs does the Clang frontend actually capture, and which
does it drop — separately for C and C++.

**Files read (repo-relative to `D:\work\workspace\idea\engine\Fathom`).**

| File | Role |
| --- | --- |
| `fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py` | the libclang sidecar: cursor walk, compact-AST emission |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/ast/AstNode.java` | generic JSON wrapper over the compact AST (no per-kind class) |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/ast/AstTranslationUnit.java` | `fromJson` / `toJson` of the sidecar payload |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/ast/AstType.java` | accessor layer over the compact type encoding |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java` | AST -> TAC lowering |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTypeMapper.java` | compact type -> `TacType` |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacType.java`, `TacFunction.java`, `TacProgram.java` | the target IR the lowering writes into |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilderContext.java` | shared builder context (SSA/CFG), used by the Clang backend |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R618FeatureMatrix.java` | the project's own coverage measurement |
| `fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/{manifest.tsv,gaps.tsv}` | the construct corpus and the project's recorded gap list |

**Important structural fact.** The `fathom-tac` builders named in the brief
(`StatementTranslator`, `ExpressionTranslator`, `DeclarationTranslator`, `InitializerTranslator`,
`DeclSpecTranslator`, `DeclaratorTranslator`) are the **CDT** backend's lowering. The Clang backend
does **not** drive them: `ClangTranslator` imports only `TacBuilderContext` and `Mem2Reg` from
`io.github.maijunsec.fathom.tac.translate`. Everything in `ClangTranslator` is a second, independent AST->TAC
lowering. So a construct that the CDT backend models and the Clang backend does not is a genuine
divergence between the two backends, not a shared helper.

**The single most important structural fact about the sidecar.** `clang_worker.py` reaches
libclang through the reduced PyPI `libclang` binding, whose `CursorKind` enum is smaller than
upstream. The worker wraps the enum in `_KindProxy`, which hands out a `_NeverKind` sentinel for
any name the binding does not define. `_NeverKind.__eq__` always returns `False`. Therefore
**every `k == _CK.<NAME>` comparison is silently dead when the reduced binding does not name
`<NAME>`** — the construct falls through to `Unknown` / `UnknownStmt` / `UnknownDecl` with no
exception and no diagnostic that names the missing name.

Two kinds are therefore recognised *by numeric value* instead of by name:

* `_KIND_TYPE_TRAIT = 136` (`CXCursor_UnaryExprOrTypeTraitExpr`) — used by `_is_type_trait`,
  which is how `sizeof` / `alignof` are recognised.
* `_KIND_IMPLICIT_CAST = 120` (`CXCursor_ImplicitCastExpr`) — **defined but never referenced
  anywhere else in the file**. It is dead code. The implicit-cast handling that exists is a
  *type-difference heuristic* in the `UNEXPOSED_EXPR` branch of `translate_expr`, not the numeric
  workaround the constant suggests was intended.

The worker's own module docstring lists the names it knows to be missing in the reduced binding:
`UCHAR16`, `UNARY_EXPR_OR_TYPE_TRAIT_EXPR`, `IMPLICIT_CAST_EXPR`, "...".

**Consequence for this audit.** "The worker handles kind X" always means *"the worker has a branch
for the name X"*. Whether that branch is reachable depends on the binding actually defining X.
This audit reports the branch, and flags the risk where the branch is load-bearing.

**How the Java side consumes the AST.** `AstNode` has no per-kind class: it is a typed accessor
over the raw JSON, keyed by the `"k"` discriminator. The set of kinds is therefore defined by two
switches, not by a schema:

* `ClangTranslator.declaration` — `Function`, `Var`, `Namespace`, `Record`, `Enum`, `Typedef`,
  `Template`, `Linkage`, `StaticAssert`, `Using`, `UnknownDecl`.
* `ClangTranslator.statementInner` — `Compound`, `DeclStmt`, `ExprStmt`, `NullStmt`, `If`,
  `While`, `Do`, `For`, `RangeFor`, `Switch`, `Case`, `Default`, `Return`, `Break`, `Continue`,
  `Goto`, `Label`, `UnknownStmt`.
* `ClangTranslator.expressionInner` — `IntLit`, `FloatLit`, `StrLit`, `CharLit`, `BoolLit`,
  `Ref`, `Member`, `Call`, `Bin`, `CompoundAssign`, `Un`, `Cond`, `Index`, `Cast`, `SizeOf`,
  `This`, `New`, `Delete`, `TypeRef`, `Lambda`, `CompoundLit`, `Designated`, `InitList`,
  `Implicit`, `Requires`, `Unknown`.

Anything outside these sets produces `ctx.emitComment("unhandled …")` — except `UnknownDecl`,
which is **silently discarded** (`ClangTranslator.declaration` returns without a comment). A
dropped *declaration* is therefore invisible in the TAC and in the diagnostics, while a dropped
*statement* or *expression* leaves a marker comment. `clang_worker.translate_decl` also does not
put the cursor kind into the `UnknownDecl` node, so even the marker cannot name what was lost.

**A note on the project's own gate.** `R618FeatureMatrix.meaningful` treats every instruction
except `Comment`, `Nop`, `Phi`, `LoopPhi`, `Label` and `Goto` as content. `TacBuilderContext.exitFunction`
emits an implicit `Return(null)` at the end of every function with a body, and `Return` is not
excluded. So **`bodyNonEmpty` is true for any function whose body node exists, even when every
statement inside it was dropped** — the "EMPTY" tier of the matrix cannot fire for a function
whose body was erased. Several findings below are exactly that case, which is why
`features2/gaps.tsv` records no `clang` gap for them.
## 1. Handled cursor kinds

87 distinct `CursorKind` names are referenced by the worker. "Handled by" is the worker symbol
that does the work. A branch is only reachable if the reduced binding defines the name; see the
`_KindProxy` note in section 0.

### 1.1 Expressions — `clang_worker.py / translate_expr`

| kind | handled by (symbol) | notes |
| --- | --- | --- |
| `INTEGER_LITERAL` | `translate_expr` | -> `IntLit`; the literal *text* is carried, parsed later by `ClangTranslator.parseInt` |
| `FLOATING_LITERAL` | `translate_expr` | -> `FloatLit` |
| `STRING_LITERAL`, `OBJC_STRING_LITERAL` | `translate_expr` | -> `StrLit`; prefixes (`u8`, `L`, `u`, `U`, `R`) are part of the text, quotes stripped by `ClangTranslator.stripQuotes` |
| `CHARACTER_LITERAL` | `translate_expr` | -> `CharLit`; only the escapes handled by `ClangTranslator.parseChar` are decoded |
| `CXX_BOOL_LITERAL_EXPR` | `translate_expr` | -> `BoolLit` |
| `CXX_NULL_PTR_LITERAL_EXPR`, `GNU_NULL_EXPR` | `translate_expr` | -> `IntLit` value `0` — the null-pointer type is lost |
| `PAREN_EXPR` | `translate_expr` | unwrapped; the operand keeps its identity |
| `NAMESPACE_REF` | `translate_expr` | -> `IntLit` `0` (a namespace has no value) |
| `TEMPLATE_REF` | `translate_expr` | -> `Ref` with `refKind=func` |
| `UNEXPOSED_ATTR`, `ALIGNED_ATTR` | `translate_expr` | operand kept, else `IntLit` `0` |
| `IMAGINARY_LITERAL` | `translate_expr` | -> `FloatLit` `0` — the imaginary part is lost |
| `CXX_THROW_EXPR` | `translate_expr` | the operand is translated and **the result discarded**; -> `IntLit` `0` |
| `DECL_STMT` (expression position) | `translate_expr` | the declaration's initializer becomes the value; the declared variable itself is not created |
| `COMPOUND_STMT` (expression position) | `translate_expr` | looks for a trailing `EXPR_STMT` child; libclang does not produce that child, so the block normally yields `IntLit` `0` |
| `GENERIC_SELECTION_EXPR` | `translate_expr` | the matching association is selected by comparing the controlling expression's type spelling; the `default` association is the fallback |
| `MEMBER_REF` | `translate_expr` | -> `Ref` `refKind=field`; used as a designated initialiser's designator |
| `DECL_REF_EXPR` | `translate_expr` | -> `Ref`; `refKind` is `func` / `enum` / `field` / `var` depending on `cursor.referenced` |
| `MEMBER_REF_EXPR` | `translate_expr` | -> `Member`; the `.` vs `->` spelling is recovered from the token stream by `TokenIndex.operator_token` |
| `CALL_EXPR` | `translate_expr` | -> `Call`; the closure shape (`operator()`), the constructor shape and the ordinary shape are told apart by `clang_worker._is_operator_ref` and `clang_worker._starts_at` |
| `BINARY_OPERATOR` | `translate_expr` | -> `Bin`; the operator spelling is recovered from the token stream (`TokenIndex.operator_token`) because the binding exposes no `clang_getCursorBinaryOperatorKind` |
| `UNARY_OPERATOR` | `translate_expr` | -> `Un`; spelling likewise from the token stream; `prefix` is derived from the operand's start offset |
| `COMPOUND_ASSIGNMENT_OPERATOR` | `translate_expr` | -> `CompoundAssign` |
| `CONDITIONAL_OPERATOR` | `translate_expr` | -> `Cond` |
| `ARRAY_SUBSCRIPT_EXPR` | `translate_expr` | -> `Index` |
| `CSTYLE_CAST_EXPR` | `translate_expr` | -> `Cast` with `cast=explicit` |
| `CXX_STATIC_CAST_EXPR` | `translate_expr` | -> `Cast` `explicit` |
| `CXX_CONST_CAST_EXPR` | `translate_expr` | -> `Cast` `explicit` |
| `CXX_REINTERPRET_CAST_EXPR` | `translate_expr` | -> `Cast` `explicit` |
| `CXX_DYNAMIC_CAST_EXPR` | `translate_expr` | -> `Cast` `explicit` — the runtime type check is not modelled |
| `CXX_FUNCTIONAL_CAST_EXPR` | `translate_expr` | -> `Cast` `explicit` |
| `INIT_LIST_EXPR` | `translate_expr` | -> `InitList` |
| `COMPOUND_LITERAL_EXPR` | `translate_expr` | -> `CompoundLit` |
| `CXX_NEW_EXPR` | `translate_expr` | -> `New`; the type reference is skipped, the remaining children become "constructor arguments" |
| `CXX_DELETE_EXPR` | `translate_expr` | -> `Delete` with `isArray`; `ClangTranslator` does not read `isArray` |
| `CXX_THIS_EXPR` | `translate_expr` | -> `This` |
| `TYPE_REF` | `translate_expr` | -> `TypeRef` |
| `LAMBDA_EXPR` | `translate_expr` | -> `Lambda` with `captures` / `params` / `body` / `retType`; the capture list is inferred by `clang_worker._lambda_captures` |
| `UNARY_EXPR_OR_TYPE_TRAIT_EXPR` (numeric 136) | `clang_worker._is_type_trait` | -> `SizeOf` with the byte count from `clang_worker._sizeof_size`; recognised by the leading token (`sizeof`, `alignof`, `_Alignof`, `__alignof__`) or by the numeric kind 136 |
| `CXX_UNARY_EXPR` | `translate_expr` | -> `IntLit` `1` (`noexcept(expr)`); the operand is translated and the result discarded |
| `REQUIRES_EXPR` | `translate_expr` | -> `Requires` (`1`); the requirement body is not executed |
| `UNEXPOSED_EXPR` | `translate_expr` | the workhorse: `Implicit` (compiler-inserted value), `Designated` (via `clang_worker._designated_init`), `Bin` (the three-way comparison), `Cast` (a named conversion), or an unwrapped operand when the type is unchanged |

### 1.2 Statements — `clang_worker.py / translate_stmt`

| kind | handled by (symbol) | notes |
| --- | --- | --- |
| `COMPOUND_STMT` | `translate_stmt` | -> `Compound` |
| `DECL_STMT` | `translate_stmt` | -> `DeclStmt` |
| `IF_STMT` | `translate_stmt` | -> `If`; the children are taken **positionally** (`cond`, `then`, `else`) with no kind check |
| `WHILE_STMT` | `translate_stmt` | -> `While`; positional children |
| `DO_STMT` | `translate_stmt` | -> `Do`; positional children |
| `FOR_STMT` | `translate_stmt` + `clang_worker._for_slots` | -> `For`; the three clauses are separated by the two top-level `;` tokens of the statement's extent |
| `CXX_FOR_RANGE_STMT` | `translate_stmt` | -> `RangeFor` with `var`, `range`, `body` |
| `SWITCH_STMT` | `translate_stmt` | -> `Switch`; positional children (`cond`, `body`) |
| `CASE_STMT` | `translate_stmt` | -> `Case` |
| `DEFAULT_STMT` | `translate_stmt` | -> `Default` |
| `RETURN_STMT` | `translate_stmt` | -> `Return` |
| `BREAK_STMT` | `translate_stmt` | -> `Break` |
| `CONTINUE_STMT` | `translate_stmt` | -> `Continue` |
| `GOTO_STMT` | `translate_stmt` | -> `Goto`; the label is taken from the `LABEL_REF` child, not from the cursor spelling |
| `LABEL_STMT` | `translate_stmt` | -> `Label` |
| `NULL_STMT` | `translate_stmt` | -> `NullStmt` |
| `UNEXPOSED_STMT` | `translate_stmt` | unwrapped (attributed statements, coroutine ramp) |
| `CXX_TRY_STMT` | `translate_stmt` | -> `Compound` with **an empty child list** |
| any expression kind | `translate_stmt` / `clang_worker._as_stmt` | -> `ExprStmt`; the test is `clang_worker._is_expression` (the binding's `kind.is_expression()`, with a fallback set) |

### 1.3 Declarations — `clang_worker.py / translate_decl`

| kind | handled by (symbol) | notes |
| --- | --- | --- |
| `FUNCTION_DECL` | `translate_decl` -> `clang_worker._translate_function` | -> `Function` |
| `CXX_METHOD` | `translate_decl` -> `_translate_function` | -> `Function` with `isMethod=true`; `ClangTranslator` does not read `isMethod` |
| `CONSTRUCTOR` | `translate_decl` -> `_translate_function` | -> `Function` with `isCtor=true`; member initialisers are collected from `MEMBER_REF` children |
| `DESTRUCTOR` | `translate_decl` -> `_translate_function` | -> `Function` with `isCtor=true` |
| `CONVERSION_FUNCTION` | `translate_decl` -> `_translate_function` | -> `Function`; the conversion itself is not modelled at a use site (see 4.3) |
| `VAR_DECL` | `translate_decl` | -> `Var` |
| `PARM_DECL` | `translate_decl` | -> `Var` with `isParam=true` |
| `FIELD_DECL` | `translate_decl` | -> `Field`; the Java side never visits a `Field` node — the layout comes from the harvested record table instead |
| `STRUCT_DECL`, `CLASS_DECL`, `UNION_DECL` | `translate_decl` | -> `Record` with `fields`, `bases`, `methods` |
| `ENUM_DECL` | `translate_decl` + `clang_worker._enum_constants` | -> `Enum` with the enumerator names and values |
| `ENUM_CONSTANT_DECL` | `clang_worker._enum_constants` | reached only as a child of an `ENUM_DECL` |
| `TYPEDEF_DECL`, `TYPE_ALIAS_DECL` | `translate_decl` | -> `Typedef` |
| `NAMESPACE` | `translate_decl` | -> `Namespace` |
| `NAMESPACE_ALIAS`, `USING_DECLARATION`, `USING_DIRECTIVE` | `translate_decl` | -> `Using` with `name` and an **always empty** `target` |
| `FUNCTION_TEMPLATE` | `translate_decl` + `_translate_function` | -> `Template` with `fn`; the *pattern* only |
| `CLASS_TEMPLATE` | `translate_decl` | -> `Template` with the children that are not template parameters |
| `TYPE_ALIAS_TEMPLATE_DECL` | `translate_decl` | -> `Template` |
| `LINKAGE_SPEC` | `translate_decl` | -> `Linkage` with `spec` and the children |
| `STATIC_ASSERT` | `translate_decl` | -> `StaticAssert` |
| `TEMPLATE_TYPE_PARAMETER` | `translate_decl` | explicitly skipped (not code) |
| `CXX_BASE_SPECIFIER` | `translate_decl` | the base name and type are collected; the access specifier and the `virtual` flag are not |

### 1.4 Kind references in the helper functions

| kind | used by | purpose |
| --- | --- | --- |
| `TYPE_REF` | `clang_worker._value_child`, `translate_expr`, `translate_decl` | identifies the type reference so it is not mistaken for a value |
| `MEMBER_REF` | `clang_worker._designated_init` | recognises a field designator |
| `INTEGER_LITERAL` | `clang_worker._designated_init`, `translate_decl` | recognises an array designator; reads an array bound |
| `LABEL_REF` | `translate_stmt` | the target of a `goto` |
| `PARM_DECL`, `COMPOUND_STMT` | `translate_decl`, `translate_expr` | structure of a function / a lambda |
| `FUNCTION_DECL`, `CXX_METHOD`, `CONSTRUCTOR`, `DESTRUCTOR`, `LAMBDA_EXPR` | `clang_worker._collect_bound_names`, `clang_worker._collect_free_names` | scope boundaries for the lambda capture inference |
| `VAR_DECL` | `clang_worker._collect_bound_names`, `_collect_free_names` | bound names |
## 2. The Java-side schema and the worker function that produces each node

`AstNode` / `AstType` are open JSON accessors — there is no per-kind Java class — so the
"schema" is the union of the `"k"` tags the worker emits and the tags the two switches in
`ClangTranslator` understand. Producer = the worker symbol that emits the tag.

| node tag (`"k"`) | produced by (worker symbol) | consumed by (Java symbol) | note |
| --- | --- | --- | --- |
| `IntLit` | `translate_expr` | `ClangTranslator.expressionInner` | |
| `FloatLit` | `translate_expr` | `expressionInner` | also used for `IMAGINARY_LITERAL` (value `0`) |
| `StrLit` | `translate_expr` | `expressionInner` | |
| `CharLit` | `translate_expr` | `expressionInner` | |
| `BoolLit` | `translate_expr` | `expressionInner` | |
| `Ref` | `translate_expr` | `ClangTranslator.reference` | `refKind` in `var` / `func` / `enum` / `field` |
| `Member` | `translate_expr` | `ClangTranslator.memberAccess` | |
| `Call` | `translate_expr` | `ClangTranslator.call` | `ctor`, `operatorCall`, `obj`, `ctorName` flags |
| `Bin` | `translate_expr` | `ClangTranslator.binary` / `assignment` | the operator spelling comes from the token stream |
| `CompoundAssign` | `translate_expr` | `ClangTranslator.compoundAssign` | |
| `Un` | `translate_expr` | `ClangTranslator.unary` | `prefix`, `synth` flags |
| `Cond` | `translate_expr` | `ClangTranslator.conditional` | |
| `Index` | `translate_expr` | `ClangTranslator.arrayAccess` | |
| `Cast` | `translate_expr` | `ClangTranslator.cast` | `cast` in `explicit` / `implicit` / `arr2ptr` / `fn2ptr` |
| `SizeOf` | `clang_worker._is_type_trait` | `expressionInner` | |
| `This` | `translate_expr` | `expressionInner` | becomes the constant `"this"` |
| `New` | `translate_expr` | `expressionInner` | -> `TacInstruction.Alloc` |
| `Delete` | `translate_expr` | `expressionInner` | -> `TacInstruction.Free`; `isArray` ignored |
| `TypeRef` | `translate_expr` | `expressionInner` | |
| `Lambda` | `translate_expr` | `expressionInner` / `ClangTranslator.lambdaFunction` | |
| `CompoundLit` | `translate_expr` | `expressionInner` | |
| `Designated` | `clang_worker._designated_init` | `ClangTranslator.initializerList` | |
| `InitList` | `translate_expr` | `initializerList` / `expressionInner` | |
| `Implicit` | `translate_expr` (`UNEXPOSED_EXPR`, no children) | `expressionInner` | an opaque constant `0` |
| `Requires` | `translate_expr` | `expressionInner` | constant `1` |
| `Unknown` | `translate_expr` (fallthrough) | `expressionInner` | emits an "unhandled expression" marker comment |
| `Compound` | `translate_stmt` | `ClangTranslator.statementInner` | |
| `DeclStmt` | `translate_stmt` | `statementInner` -> `localDeclaration` | |
| `ExprStmt` | `translate_stmt` / `_as_stmt` | `statementInner` | |
| `NullStmt` | `translate_stmt` | `statementInner` | |
| `If` / `While` / `Do` / `For` / `RangeFor` / `Switch` | `translate_stmt` | `ifStatement` / `whileStatement` / `doStatement` / `forStatement` / `rangeForStatement` / `switchStatement` | |
| `Case` / `Default` | `translate_stmt` | `switchStatement` | |
| `Return` / `Break` / `Continue` / `Goto` / `Label` | `translate_stmt` | `statementInner` | |
| `UnknownStmt` | `translate_stmt` (fallthrough) | `statementInner` | emits an "unhandled statement" marker comment |
| `Function` | `translate_decl` -> `_translate_function` | `ClangTranslator.function` | `name`, `parent`, `ret`, `params`, `body`, `inits`, `storage`, `isMethod`, `isCtor`, `isVirtual`, `isDefinition` |
| `Var` | `translate_decl` | `ClangTranslator.globalVariable` / `localDeclaration` | `isParam`, `isField`, `arraySize`, `isArray`, `storage` |
| `Field` | `translate_decl` | *never consumed* | the Java side ignores it; the layout comes from the record table |
| `Record` | `translate_decl` | `ClangTranslator.record` | only `name`, `isDefinition` and `methods` are read; `fields` and `bases` are ignored |
| `Enum` | `translate_decl` | `ClangTranslator.enumeration` | |
| `Typedef` | `translate_decl` | `ClangTranslator.typedef` | |
| `Namespace` | `translate_decl` | `ClangTranslator.namespace` | |
| `Using` | `translate_decl` | `ClangTranslator.declaration` (ignored) | `target` is always empty |
| `Template` | `translate_decl` | `ClangTranslator.template` | `fn` + `children`; `isFunctionTemplate` ignored |
| `Linkage` | `translate_decl` | `ClangTranslator.declaration` | `spec` ignored; the children are lowered |
| `StaticAssert` | `translate_decl` | `ClangTranslator.declaration` (ignored) | |
| `UnknownDecl` | `translate_decl` (fallthrough) | `ClangTranslator.declaration` (ignored, **no marker**) | the node carries no cursor kind, so the loss is unnamed |

### 2.1 The type encoding

`clang_worker.encode_type` produces the `"t"` tags; `ClangTypeMapper.toTac` consumes them.

| `"t"` tag | produced for | mapped by `ClangTypeMapper.toTac` to |
| --- | --- | --- |
| `void`, `bool`, `char`, `uchar`, `wchar`, `char16`, `char32`, `short`, `ushort`, `int`, `uint`, `long`, `ulong`, `longlong`, `ulonglong`, `int128`, `uint128`, `float`, `double`, `ldouble` | the primitive kinds listed in `clang_worker._PRIM_SPEC` | `TacType.Primitive` |
| `nullptr` | `TypeKind.NULLPTR` | `TacType.Pointer(Void)` |
| `ptr`, `blockptr` | pointers | `TacType.Pointer` |
| `lref`, `rref` | C++ references | `TacType.Reference` |
| `array` | constant / incomplete / variable / dependent-sized arrays | `TacType.Array` — the length is `size`, and `-1` (unknown) becomes `0` |
| `record` | a struct / class / union | `TacType.Struct` or `TacType.Union` |
| `enum` | an enumeration | `TacType.Enum` with the **full int range**; the `signed` flag the worker computes is never read |
| `typedef` | a typedef | the underlying type (the typedef itself is transparent) |
| `func` | a function prototype | `TacType.Function`; the `variadic` flag the worker computes is never read |
| `memptr` | a pointer-to-member | `TacType.MemberPointer(UNKNOWN, …)` — the class type is lost |
| `complex` | `_Complex` / `_Imaginary` | `TacType.Complex` |
| `vector` | a SIMD vector | `TacType.Vector(elem, 4)` — the lane count is hard-coded to 4 |
| `unknown` | everything else, incl. `_Atomic`, `FUNCTIONNOPROTO`, `Auto`, `Dependent`, `Overload`, `Unexposed` | `TacType.UNKNOWN` |

`TacType.Qualified` and `TacType.Atomic` exist in the IR and `ClangTypeMapper.aggregateOf` /
`ClangTranslator.arrayOf` know how to *unwrap* them — but **no code path ever creates them**, so
`const` / `volatile` / `restrict` and `_Atomic` never appear in a Clang-produced TAC.

---

## 3. Constructs dropped or partially captured — C

Status key: `captured` = the frontend emits it into the AST/TAC; `partial` = emitted but something
essential is lost; `dropped` = no representation at all; `silent-loss` = dropped in a way that
makes the analysis produce a *wrong* answer rather than merely less information.

### 3.1 Functions, parameters, linkage

| construct | C/C++ | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- | --- |
| function definition | C/C++ | captured | `clang_worker.translate_decl` -> `_translate_function`; `ClangTranslator.function` | — |
| function declaration (no body) | C/C++ | captured (deliberately not a TAC function) | `ClangTranslator.function` returns early when `body` is null | no TAC function is emitted; cross-TU resolution has to use the name only |
| `static` function | C/C++ | captured | `clang_worker.storage_of` | `ClangTranslator` never reads `storage` for a function |
| `inline` function | C/C++ | dropped | `clang_worker.storage_of` maps only `STATIC`, `EXTERN`, `AUTO`, `REGISTER` | `inline` is not a libclang storage class; the flag never reaches the AST |
| variadic function (`...`) | C/C++ | partial | `clang_worker.encode_type` (`variadic` flag); `ClangTypeMapper.toTac` `"func"` case | the flag is computed and then discarded: `TacType.Function.isVariadic` is always `false` |
| `va_arg(ap, T)` | C/C++ | dropped | no `VA_ARG_EXPR` branch in `clang_worker.translate_expr` | the read of a variadic argument never reaches the TAC |
| K&R definition (`f(a,b) int a; …`) | C | partial | `clang_worker.translate_decl` -> `_translate_function`; `clang_worker.encode_type` | the function type is `FUNCTIONNOPROTO`, which `encode_type` does not handle -> `{"t":"unknown"}`; the parameters and the body are still lowered |
| nested function (GNU extension) | C | dropped | `clang_worker.translate_stmt` has no `FUNCTION_DECL` case | the nested function and its body are dropped as an `UnknownStmt` |
| `__attribute__((noreturn))` / `((cleanup(f)))` | C | dropped | no attribute branch on a declaration | the `cleanup` call on scope exit is not modelled at all |
| function pointer declaration `int (*fp)(int)` | C/C++ | captured | `clang_worker.translate_decl` skips the declarator's `PARM_DECL` child | the declarator's parameter is mistaken for an initialiser unless skipped; it is |
| `extern "C"` linkage | C++ | captured (linkage ignored) | `clang_worker.translate_decl` -> `Linkage`; `ClangTranslator.declaration` | the `spec` (`"C"`) is not read; the effect (no mangling) is nevertheless the wanted one |
| default argument | C++ | **silent-loss** | `clang_worker.translate_expr` `UNEXPOSED_EXPR` branch -> `Implicit`; `ClangTranslator.expressionInner` `"Implicit"` | see 4.1 |

### 3.2 Declarations, initializers, types

| construct | C/C++ | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- | --- |
| variable declaration | C/C++ | captured | `clang_worker.translate_decl`; `ClangTranslator.localDeclaration` | — |
| scalar initialiser | C/C++ | captured | same | — |
| braced initialiser list | C/C++ | captured | `clang_worker.translate_expr` `INIT_LIST_EXPR`; `ClangTranslator.initializerList` | — |
| designated initialiser `.f = v` | C/C++ | captured | `clang_worker._designated_init`; `ClangTranslator.initializerList` | — |
| designated initialiser `[i] = v` | C/C++ | **silent-loss** | `clang_worker._designated_init` accepts an `INTEGER_LITERAL` designator; `ClangTranslator.initializerList` (array branch) uses the **positional** index `i` | see 4.2 |
| compound literal `(struct P){…}` | C/C++ | captured | `clang_worker.translate_expr` `COMPOUND_LITERAL_EXPR`; `ClangTranslator.expressionInner` | the object's lifetime / address identity is not modelled beyond a fresh SSA version |
| `static` local | C | captured | `clang_worker.storage_of` | — |
| `extern` local | C | captured | `clang_worker.storage_of` | — |
| `thread_local` / `_Thread_local` | C/C++ | dropped | `clang_worker.storage_of` maps no thread-local storage class | the variable is modelled as an ordinary global; a shared-state (race) analysis sees a thread-local as a plain global |
| `const` / `volatile` / `restrict` qualifiers | C/C++ | dropped | `clang_worker.encode_type` emits no qualifier tag; `ClangTypeMapper.toTac` has no qualifier case | `TacType.Qualified` exists in the IR but is never produced: the qualifier is absent from the TAC, so const-correctness and write-protection are unmodelled |
| `_Atomic T` | C | dropped | `clang_worker.encode_type` has no `_TK.ATOMIC` branch -> `{"t":"unknown"}` | the variable's type is `TacType.UNKNOWN`: its size and its atomicity are both lost |
| bitfield member `int a : 3;` | C/C++ | **silent-loss** | `clang_worker.encode_record_type` / `_harvest_one` record only `name` + `type`; `ClangTypeMapper.record` | see 4.6 |
| anonymous struct / union member (C11) | C/C++ | **silent-loss** | `clang_worker._record_fields`; `ClangTypeMapper.fieldOrdinalOf` | see 4.7 |
| flexible array member `int data[];` | C/C++ | partial | `clang_worker.encode_type` (`INCOMPLETEARRAY` -> `size: -1`) | the field's length is unknown -> `TacType.Array(elem, 0)` |
| variable-length array `int a[n];` | C | **silent-loss** | `clang_worker.translate_decl` (the bound is only read from an `INTEGER_LITERAL` child); `ClangTranslator.localDeclaration` | see 4.8 |
| `int a[] = {1,2,3};` | C/C++ | **silent-loss** | `clang_worker.encode_type` (`INCOMPLETEARRAY`); `ClangTranslator.localDeclaration` / `initializerList` | see 4.8 |
| `typedef` | C/C++ | captured | `clang_worker.translate_decl`; `ClangTranslator.typedef` | the typedef is transparent in the TAC: `typedef:"name"` maps to the underlying type |
| elaborated type spelling `struct Foo x;` | C/C++ | captured | `clang_worker.encode_type` (`ELABORATED` -> the declaration's type) | the elaborated spelling is canonicalised away |
| enum | C/C++ | captured | `clang_worker.translate_decl`; `ClangTranslator.enumeration` | — |
| enum with a fixed underlying type | C/C++ | **silent-loss** | `clang_worker.encode_type` (`_type_is_signed(decl.type)`); `ClangTypeMapper.toTac` `"enum"` case | see 4.5 |
| `static_assert` | C/C++ | captured (ignored) | `clang_worker.translate_decl` -> `StaticAssert`; `ClangTranslator.declaration` | the assertion itself is not checked (the compiler already checked it) |
| function-scope `static_assert` | C/C++ | dropped (marker) | `clang_worker.translate_stmt` has no `STATIC_ASSERT` case | the statement becomes an `UnknownStmt` with an "unhandled statement" marker |
| `__attribute__((packed))` / `((aligned))` | C | dropped | `clang_worker.encode_record_type` records only the field list and the total size | the packing is lost: the field sizes are the unpacked ones while the total size is the packed one |
| `typeof` / `__typeof__` used as a *type* | C23 | captured | the resolved type arrives through `cursor.type` in `clang_worker.translate_decl` | — |
| `typeof` / `__typeof__` used as an *expression* | C23 | dropped | `clang_worker._TYPE_TRAIT_TOKENS` lists only `sizeof` / `alignof` / `_Alignof` / `__alignof__` | the operand of the `typeof` expression is dropped |
| `_BitInt` (C23) | C23 | dropped | `clang_worker._PRIM_SPEC` has no bit-int entry -> `{"t":"unknown"}` | the variable's type is unknown: no size, no range |

### 3.3 Statements

| construct | C/C++ | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- | --- |
| `if` / `else` | C/C++ | captured | `clang_worker.translate_stmt`; `ClangTranslator.ifStatement` | — |
| `if` with an init-statement (`if (init; cond)`) | C/C++ | **silent-loss** | `clang_worker.translate_stmt` `IF_STMT` branch takes the children positionally | see 4.4 |
| `while` / `do-while` | C/C++ | captured | `clang_worker.translate_stmt`; `whileStatement` / `doStatement` | — |
| `for` | C/C++ | captured | `clang_worker._for_slots`; `ClangTranslator.forStatement` | the three clauses are separated by counting `;` tokens; a `;` inside a nested expression's extent is excluded by the operand-extent filter |
| `for` with a declaration in the init clause | C/C++ | captured | `clang_worker._for_slots` (a `VAR_DECL` child becomes a `DeclStmt`) | — |
| `switch` | C/C++ | captured | `clang_worker.translate_stmt`; `ClangTranslator.switchStatement` | — |
| `switch` with an init-statement | C/C++ | **silent-loss** | `clang_worker.translate_stmt` `SWITCH_STMT` branch takes the children positionally | see 4.4 |
| `case` / `default` | C/C++ | captured | `ClangTranslator.switchStatement` | a GNU case range (`case 1 ... 5:`) becomes a single case value |
| `return` / `break` / `continue` / `goto` / label / `;` | C/C++ | captured | `clang_worker.translate_stmt`; `ClangTranslator.statementInner` | — |
| `goto` into a block | C/C++ | captured | `clang_worker.translate_stmt` reads the `LABEL_REF` child | — |

### 3.4 Expressions

| construct | C/C++ | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- | --- |
| integer / floating / string / character literal | C/C++ | captured | `clang_worker.translate_expr` | only the literal text is carried; the suffix (`LL`, `u`, `f`) is part of the text and is parsed by `ClangTranslator.parseInt` / `parseDouble` |
| `sizeof` / `alignof` | C/C++ | captured | `clang_worker._is_type_trait` + `_sizeof_size` | `sizeof` of a builtin type is read from the token spelling via `_BUILTIN_TYPE_SIZES`; a type outside that table yields `0` |
| implicit conversion (int -> double, …) | C/C++ | **silent-loss** | `clang_worker.translate_expr` `UNEXPOSED_EXPR` branch: an "implicit" conversion returns the operand with a rewritten type; `ClangTranslator.cast` only emits a `Cast` for a *named* cast | see 4.9 |
| explicit cast | C/C++ | captured | `clang_worker.translate_expr` (the six cast kinds) | — |
| array subscript | C/C++ | captured | `clang_worker.translate_expr`; `ClangTranslator.arrayAccess` | — |
| `.` / `->` member access | C/C++ | captured | `clang_worker.translate_expr` `MEMBER_REF_EXPR` | the field's ordinal is resolved by *name* against the harvested layout |
| unary `+ - ! ~ * & ++ --` | C/C++ | captured | `clang_worker.translate_expr` `UNARY_OPERATOR`; `ClangTranslator.unary` | the spelling comes from the token stream |
| binary operators | C/C++ | captured | `clang_worker.translate_expr` `BINARY_OPERATOR`; `ClangTranslator.binaryOperator` | the spelling comes from the token stream |
| compound assignment `+= -= …` | C/C++ | captured | `clang_worker.translate_expr`; `ClangTranslator.compoundAssign` | a compound assignment to a non-variable target is lowered to its right-hand side only |
| conditional operator `?:` | C/C++ | captured | `clang_worker.translate_expr`; `ClangTranslator.conditional` | — |
| comma operator | C/C++ | captured | `ClangTranslator.binaryOperator` (`","` -> `BinaryOperator.COMMA`) | — |
| function call | C/C++ | captured | `clang_worker.translate_expr`; `ClangTranslator.call` | the callee is a bare name; the receiver of a member call is evaluated but **not** passed as an argument (deliberate, to keep the sink-family argument positions) |
| assignment `=` | C/C++ | captured | `ClangTranslator.assignment` (recognised by the `Bin` node's `=` spelling) | — |
| `_Generic` | C11 | captured | `clang_worker.translate_expr` `GENERIC_SELECTION_EXPR` | the association is chosen by comparing type *spellings*; a spelling difference selects the wrong association |
| statement expression `({ … })` (GNU) | C/C++ | dropped | no `GNU_EXPR` branch in `clang_worker.translate_expr` | the whole statement expression is dropped |
| `__builtin_va_arg` | C/C++ | dropped | no branch in `clang_worker.translate_expr` | the argument read is dropped |
---

## 4. Constructs dropped or partially captured — C++

### 4.1 Classes, members, access, inheritance

| construct | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- |
| class / struct / union definition | captured | `clang_worker.translate_decl` -> `Record`; `ClangTranslator.record` | the `kind` (`class` / `struct` / `union`) is read by the type mapper, but a `class` becomes a `TacType.Struct` like any other |
| field declaration | partial | `clang_worker.translate_decl` -> `Field`; `ClangTranslator.record` ignores the `fields` list | the `Field` node is emitted and never read; the layout is taken from the harvested record table instead, keyed by *name* |
| access specifier `public:` / `private:` / `protected:` | dropped | `clang_worker.translate_decl` (the record branch only looks for `CXX_BASE_SPECIFIER`, methods and `FUNCTION_TEMPLATE`) | access control is not modelled at all; `CXX_ACCESS_SPECIFIER` children are silently ignored |
| member function | captured | `clang_worker.translate_decl` -> `_translate_function`; `ClangTranslator.record` -> `function` | — |
| `static` member function | captured | `clang_worker.storage_of` | — |
| `virtual` method | partial | `clang_worker._translate_function` sets `isVirtual`; `ClangTranslator` never reads it | the flag is computed and discarded: the TAC has no virtual dispatch |
| pure virtual method `= 0` | partial | same | "pure" is not distinguished from "declared but not defined"; the method has no body, so `ClangTranslator.function` drops it entirely |
| `override` / `final` | dropped | no branch in `clang_worker._translate_function` | — |
| constructor | captured | `clang_worker._translate_function` | the member initialiser list is collected from `MEMBER_REF` children |
| destructor | captured | `clang_worker._translate_function` | the destructor body is lowered, but the destructor is **not called** at the end of a scope or at `delete` — `ClangTranslator.expressionInner` `"Delete"` only emits a `Free` |
| delegating constructor / inherited constructor | partial | `clang_worker._translate_function` | a delegating constructor's target is an ordinary call; the inherited-constructor form is not distinguishable |
| conversion operator `operator int()` | partial | `clang_worker._translate_function` (the method itself) | a *use* of the conversion is an implicit conversion, and the implicit-conversion path is transparent (4.9): the conversion call is never made |
| operator overload (`operator+`, `operator==`, …) | partial | `clang_worker._translate_function` (the method); `ClangTranslator.call` | the method is lowered under its `operator+` spelling; the *overload set* is not resolved at the call site — see 4.10 |
| `operator new` / `operator delete` | dropped as special | `clang_worker._translate_function` | they are ordinary methods named `operator new`; the allocation is modelled by `ClangInstruction.Alloc` in `ClangTranslator.expressionInner` `"New"` and never calls the user's `operator new` |
| inheritance / base classes | partial | `clang_worker.translate_decl` collects `bases`; `ClangTranslator.record` ignores `bases` | the bases never reach the TAC: no base class in the hierarchy, no inherited fields |
| inherited member access | **silent-loss** | `clang_worker._harvest_one` records only the record's *own* `FIELD_DECL` children; `ClangTypeMapper.fieldOrdinalOf` | see 4.6 |
| `friend` declaration | dropped (invisible) | no `FRIEND_DECL` branch in `clang_worker.translate_decl` -> `UnknownDecl`; `ClangTranslator.declaration` ignores `UnknownDecl` | the friend declaration produces no node, no marker and no diagnostic |
| local class (a class defined inside a function) | dropped (marker) | `clang_worker.translate_stmt` has no `CLASS_DECL` case | the class and all of its methods are dropped as an `UnknownStmt` |
| `mutable` member | dropped | `clang_worker.storage_of` maps no `mutable` | — |
| `enum class` / scoped enum | captured | `clang_worker.translate_decl` -> `Enum` | the scoping is not modelled: an enumerator of a scoped enum is an ordinary `Ref` with `refKind=enum` |
| bitfield member | **silent-loss** | as in 3.2 | see 4.6 |
| `struct`/`class` forward declaration | partial | `clang_worker.translate_decl` -> `Record` with `isDefinition=false` | — |

### 4.2 Templates

| construct | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- |
| function template | partial | `clang_worker.translate_decl` -> `Template` + `_translate_function`; `ClangTranslator.template` | only the *pattern* body is analysed; the instantiations are not in the AST. The limit is reported as a diagnostic, so this is a documented degradation rather than a silent one |
| class template | partial | `clang_worker.translate_decl` -> `Template` | the template's *type parameters* are dropped (`TEMPLATE_TYPE_PARAMETER` is skipped; a non-type parameter has no branch and becomes an invisible `UnknownDecl`) |
| template specialisation `template<> struct S<int>` | **silent-loss** | `clang_worker._harvest_one` keys the record table by **name only**; `ClangTypeMapper.harvest` / `record` look the layout up by name | see 4.11 |
| template instantiation | dropped | not exposed by libclang | a template instantiated with a different type than the pattern is analysed only through the pattern |
| concept / `requires` clause | dropped | no branch for a concept declaration in `clang_worker.translate_decl`; `REQUIRES_EXPR` is handled only as an expression | the constraint is not modelled; the compiler already checked it |
| variadic template parameter pack | dropped | `clang_worker.translate_decl` (the `…` is not a parameter) | the pack expansion is not modelled |
| template argument list | dropped | not carried by the `Template` node | — |

### 4.3 Namespaces, using, linkage

| construct | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- |
| namespace | captured | `clang_worker.translate_decl` -> `Namespace`; `ClangTranslator.namespace` | the qualified name is built by `TacBuilderContext.currentNamespace` (`ns::name`) |
| nested namespace `namespace A::B` | partial | `clang_worker.translate_decl` | the qualification depends on how the binding nests the `NAMESPACE` cursors |
| anonymous namespace | partial | `ClangTranslator.namespace` (an empty name is not pushed) | the anonymous namespace's members are not qualified, so they collide with identically named members of another translation unit |
| inline namespace | partial | `clang_worker.translate_decl` -> `Namespace` | the "inline" property is not carried: the members are qualified with the inline namespace, although C++ says they are also visible in the enclosing namespace |
| `using` declaration `using std::cout;` | dropped (target) | `clang_worker.translate_decl` -> `Using` with `target=""`; `ClangTranslator.declaration` ignores `Using` | the aliased target is lost and the declaration itself is ignored |
| `using` directive `using namespace std;` | dropped | same | the directive has no effect in the TAC: an unqualified call to a name from `std` is not qualified with `std::` |
| namespace alias `namespace fs = std::filesystem;` | dropped (target) | same | the alias target is lost: every name reached through the alias is unqualified |
| `using enum` (C++20) | dropped | no branch | — |

### 4.4 Expressions and statements

| construct | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- |
| `new T(args)` | partial | `clang_worker.translate_expr` `CXX_NEW_EXPR`; `ClangTranslator.expressionInner` `"New"` | the constructor is **not called**: an `Alloc` is emitted, and the constructor body (which may initialise the object) never runs. The array form `new T[n]` loses its size |
| placement `new (buf) T(args)` | **silent-loss** | same | see 4.12 |
| `delete p` | captured | `clang_worker.translate_expr` `CXX_DELETE_EXPR`; `ClangTranslator.expressionInner` `"Delete"` | the destructor is not called |
| `delete[] p` | partial | the worker emits `isArray`, `ClangTranslator` does not read it | `delete[]` and `delete` are indistinguishable in the TAC |
| `throw expr` | **silent-loss** | `clang_worker.translate_expr` `CXX_THROW_EXPR` | see 4.13 |
| `try { } catch (T e) { }` | **silent-loss** | `clang_worker.translate_stmt` `CXX_TRY_STMT` returns `Compound` with an empty child list | see 4.3 (details below) |
| `catch` clause | dropped | `clang_worker.translate_stmt` has no `CXX_CATCH_STMT` branch — and the `CXX_TRY_STMT` branch never visits the try's children | the handler, its exception variable and its body are gone |
| `noexcept(expr)` | **silent-loss** | `clang_worker.translate_expr` `CXX_UNARY_EXPR` / `_is_type_trait` | see 4.14 |
| `noexcept` as a function specifier | dropped | `clang_worker._translate_function` does not read the exception specification | — |
| `dynamic_cast<T>(p)` | **silent-loss** | `clang_worker.translate_expr` (all six cast kinds share one branch) | see 4.15 |
| `typeid(x)` | dropped | no `CXX_TYPEID_EXPR` branch in `clang_worker.translate_expr` | the expression becomes an `Unknown` with a marker; the operand is dropped |
| lambda | partial | `clang_worker.translate_expr` `LAMBDA_EXPR`; `ClangTranslator.expressionInner` `"Lambda"` / `lambdaFunction` | the capture *mode* is not modelled and the init-capture is not modelled — see 4.9 / 4.16 |
| generic lambda (`[](auto x){}`) | partial | `clang_worker.translate_expr` | the parameter's deduced type is whatever the binding reports |
| range-based `for (auto v : c)` | **silent-loss** | `clang_worker.translate_expr` `CXX_FOR_RANGE_STMT`; `ClangTranslator.rangeForStatement` | see 4.17 |
| `auto` type deduction | captured | the deduced type arrives through `cursor.type` | — |
| `decltype` | partial | the resolved type arrives through `cursor.type` | the expression inside `decltype` is not evaluated (correct) but its *type* is not the declared one in every case |
| `constexpr` function / variable | dropped (flag) | `clang_worker.storage_of` maps no `constexpr` | the flag is lost; a `constexpr` variable is an ordinary variable and a `constexpr` function is an ordinary function |
| `consteval` / `constinit` | dropped | same | — |
| `nullptr` | partial | `clang_worker.translate_expr` -> `IntLit` `0` | `nullptr` becomes the integer `0` with an integer type; a null-pointer comparison sees an `int` |
| `static_assert` | captured (ignored) | `clang_worker.translate_decl` -> `StaticAssert` | — |
| `this` | partial | `clang_worker.translate_expr` -> `This`; `ClangTranslator.expressionInner` | `this` becomes the opaque constant `"this"`; a member read through it has no object to read from — see 4.6 |
| `->*` / `.*` member pointer | dropped | no branch in `clang_worker.translate_expr` | — |
| `friend` | dropped | as in 4.1 | — |
| `= default` / `= delete` | dropped | `clang_worker._translate_function` | a deleted function is still lowered as an ordinary (empty) function; a defaulted one loses the fact that it was defaulted |
| explicit object parameter (C++23) | dropped | `clang_worker._translate_function` | the parameter is lowered as an ordinary parameter |
| `if constexpr` | captured | `clang_worker.translate_stmt` `IF_STMT` | without an init-statement the positional child layout is correct |

### 4.5 Types

| construct | status | evidence (file + symbol) | what is lost |
| --- | --- | --- | --- |
| lvalue reference `T&` | captured | `clang_worker.encode_type` (`lref`) | `TacType.Reference` — the reference-ness is kept but the aliasing is not modelled (a reference is a copy in the TAC) |
| rvalue reference `T&&` | captured | `clang_worker.encode_type` (`rref`) | as above; the move semantics are not modelled |
| `const` / `volatile` | dropped | `clang_worker.encode_type` emits no qualifier tag | as in 3.2 |
| function pointer | captured | `clang_worker.encode_type` (`ptr` -> `func`) | — |
| member pointer `T C::*` | partial | `clang_worker.encode_type` (`memptr`); `ClangTypeMapper.toTac` | the class type is `TacType.UNKNOWN` |
| `auto` | partial | `clang_worker.encode_type` (no `Auto` branch) | the *declared* `auto` is transparent, but a deduced type in a template that is still dependent is `unknown` |
| `decltype(auto)` | partial | as above | — |
| `std::atomic<int>` | dropped | not a libclang type kind; the template instantiation's type is unknown | — |
| `std::complex` | partial | `clang_worker.encode_type` (`complex`) | only the builtin `_Complex` is modelled; the `std::` template is not |
| `char16_t` / `char32_t` | captured | `clang_worker._PRIM_SPEC`; `ClangTypeMapper.toTac` | — |
| `char8_t` (C++20) | partial | `clang_worker._PRIM_SPEC` has no `char8` entry | it falls into whichever builtin the binding reports for `char8_t`; the distinct type is lost |
| `wchar_t` | captured | `clang_worker._PRIM_SPEC` | in C++ `wchar_t` is a distinct type; the TAC has one `WCHAR` kind for both languages |
| `char8_t` / `char16_t` literals (`u8"…"`, `u"…"`) | captured as text | `clang_worker.translate_expr` -> `StrLit` | the prefix is part of the literal text; the *encoding* is not modelled |
---

## 5. Silent-loss findings

Ordered by impact. Each entry: what the source does -> what the frontend produces -> what the
analysis would wrongly conclude. "Confirmed" means the conclusion follows from reading the code
alone; "runtime-dependent" marks the one case where the libclang child order has to be confirmed
against the installed binding.

### S1. The whole `try` / `catch` region is erased (C++)

**Source.** `try { free(p); } catch (const E &e) { log(e); }`

**What the frontend produces.** `clang_worker.translate_stmt` handles `CXX_TRY_STMT` by returning
`node("Compound", cursor, children=[])` — an empty compound. The try's children are never
visited, so the try body, every `catch` clause, the handler's exception variable and the handler
body all disappear. `ClangTranslator.statementInner` lowers the empty `Compound` to nothing at
all: no marker comment, no diagnostic.

**What the analysis would wrongly conclude.** The `free(p)` inside the `try` is not in the TAC.
A use-after-free / double-free checker sees no free at all and reports nothing; a leak checker
sees the pointer still live. The corpus file
`features2/cxx/cpp98_try_catch_throw.cpp` is exactly this shape: its whole body is inside a
`try`, so the lowered function contains only the implicit return.

**Why the project's own gate does not catch it.** `R618FeatureMatrix.meaningful` counts the
implicit `Return` that `TacBuilderContext.exitFunction` emits, so the function is never "EMPTY";
and the worker emits no marker for the dropped try. `features2/gaps.tsv` therefore records no
`clang` gap for `CPP98.TRY_CATCH_THROW`.

### S2. C++ member-field values are not modelled at all (C++)

**Source.**

```cpp
class C { int v; public: void set(int x){ v = x; } int get(){ return v; } };
void f(C *c){ c->set(7); if (c->get() == 7) { /* … */ } }
```

**What the frontend produces.** An implicit field access is turned into a `Ref` with
`refKind=field` by `clang_worker.translate_expr`; `ClangTranslator.reference` then *invents* a
value for it: a fresh allocation for a pointer field, a zero otherwise, with the comment
`"field <name> of <class>: read through this (value not modelled)"`. A write through `this`
(`v = x` inside a method) is lowered by `ClangTranslator.memberInitialisers` / `assignment` as an
assignment to a *local* named after the field — the doc comment on `memberInitialisers` says so
explicitly: *"The value is therefore visible, but it does not reach the methods that read the
field."* The TAC has no object model at all.

**What the analysis would wrongly conclude.** `c->get()` is modelled as returning an unknown
value, so `c->get() == 7` is not decidable: a checker concludes the condition may be false. A
taint flow through a member (`c->set(tainted)` then a later read of the member) is lost. Any
C++ analysis that depends on the value of a member variable is answering about a value that does
not exist.

### S3. A range-based `for` is lowered as a single-iteration `if` (C++)

**Source.** `features2/cxx/cpp11_range_for.cpp`:

```cpp
int data[4] = {1, 2, 3, 4};
int sum = 0;
for (int v : data) { sum += v; }
return sum;
```

**What the frontend produces.** `clang_worker.translate_expr` emits `RangeFor` with `var`,
`range` and `body`. `ClangTranslator.rangeForStatement` lowers it as a loop whose *test* is the
range expression itself: `Branch(cond, bodyLabel, exitLabel)` with `cond = expression(range)`.
The range object is a pointer/array, so the test is a constant-true condition; the loop runs
**once**. The four iterations of the real loop do not exist in the TAC.

**What the analysis would wrongly conclude.** `sum` is 4 in the source and 1 in the TAC. Any
loop-carried reasoning — an induction-variable analysis, a loop-bound check, a check that
"the write inside the loop is out of bounds on the second iteration" — concludes the body
executes at most once. A buffer overflow that only happens on the third iteration is invisible.

### S4. `if` / `switch` with an init-statement: the children are taken positionally (C++17 / C23)

**Source.** `features2/cxx/cpp17_if_init.cpp`:

```cpp
if (int v = n * 2; v > 4) { return v; }
```

and `features2/cxx/cpp17_switch_init.cpp`:

```cpp
switch (int v = n; v) { case 1: return 10; default: return 20; }
```

**What the frontend produces.** `clang_worker.translate_stmt` reads the `IF_STMT` children as
`kids[0]=cond`, `kids[1]=then`, `kids[2]=else`, and the `SWITCH_STMT` children as
`kids[0]=cond`, `kids[1]=body` — **without checking the kind of any child**. libclang's
`CursorVisitor` visits an init-statement *before* the condition, so with an init-statement the
positions shift by one: for the `if`, the "condition" becomes the initializer `n * 2`, the "then"
branch becomes the real condition `v > 4` (a boolean expression used as a statement), the "else"
branch becomes the real then-block, and the real else-block is dropped. For the `switch`, the
"condition" becomes the init and the "body" becomes the condition, so **every case body is
lost** and the dispatch is on the wrong value.

**What the analysis would wrongly conclude.** For the `if`: the branch polarity is inverted and
`v` is never declared, so the return of `v` is read from an undeclared variable. For the
`switch`: the function has no `case`/`default` bodies at all — the TAC contains only the
implicit return, so the analysis concludes the function returns nothing.

**Confidence.** The positional assumption and the consequence are confirmed by reading the
worker. The libclang child order (init before condition) is the documented behaviour of
`clang_visitChildren` for `IfStmt` / `SwitchStmt` but was **not executed here** — the binding is
not installed in this environment. This is the one finding that should be re-checked against a
live parse.

### S5. Lambda captures: the mode is not modelled and an init-capture's value is lost (C++)

**Source.** `features2/cxx/cpp14_lambda_init_capture.cpp`:

```cpp
int total = 0;
auto f = [total = n * 2]() mutable { total += 1; return total; };
return f();
```

**What the frontend produces.** `clang_worker.translate_expr` derives the capture list with
`clang_worker._lambda_captures`, which *infers* it: it takes the free names of the lambda body
and intersects them with the names the enclosing function binds (`clang_worker._collect_free_names`
/ `_collect_bound_names`). The capture *mode* (by value vs by reference) is not recorded, and the
initializer of an init-capture is not read at all. `total` is a local of the enclosing function,
so the inference produces the capture `{total}` with the *outer* `total`'s type — the value
`n * 2` never appears anywhere. `ClangTranslator.lambdaFunction` then passes the captured
variables **by value** as the closure's leading parameters, and `capturedValues` reads their
current value with `ctx.currentVersion`.

**What the analysis would wrongly conclude.** The closure captures `total == 0` instead of
`n * 2`, and it captures a *copy*, so `total += 1` inside the closure updates the copy. The
function returns 0 in the TAC where the source returns `n * 2 + 1`.

The same mechanism makes the by-reference capture of
`features2/cxx/cpp11_lambda_capture_all.cpp` (`auto g = [&]() { total += local; };`) write to a
copy: the outer `total` is unchanged in the TAC.

### S6. An array with an unknown length becomes a zero-length array (C / C++)

**Source.** `features2/c/c99_vla.c`:

```c
int buf[n];
for (i = 0; i < n; i++) { buf[i] = i; }
```

and `features2/c/c99_compound_literal.c`:

```c
int *p = (int[]){1, 2, 3};
return p[0] + p[2];
```

**What the frontend produces.** `clang_worker.translate_decl` reads an array bound only from an
`INTEGER_LITERAL` child, so a VLA has no bound at all. `clang_worker.encode_type` emits
`{"t":"array", …, "size": -1}` for an incomplete or variable-length array, and
`ClangTypeMapper.toTac` turns `-1` into `0` (`Math.max(0, len)`). `ClangTranslator.localDeclaration`
then *rebuilds* the type as `new TacType.Array(elementOf(type), Math.max(0L, len))` with `len == 0`.

**What the analysis would wrongly conclude.** `buf` is a zero-length array, so **every** write
`buf[i] = i` is an out-of-bounds write — a false positive on each iteration — while the size
expression `n` is never evaluated, so the loop's trip count is unknown. The compound literal
`(int[]){1,2,3}` is likewise a zero-length array, and the initialiser list then performs three
`ArrayStore`s into it, two of which are out of bounds, while `p[2]` reads an element the
analysis believes was never written.

### S7. A designated initialiser with an array designator writes to the wrong index (C / C++)

**Source.** `features2/c/c99_designated_init.c`:

```c
int arr[5] = {[1] = 10, [4] = 40};
return s.a + s.c + arr[1] + arr[4];
```

**What the frontend produces.** `clang_worker._designated_init` recognises an array designator
(an `INTEGER_LITERAL` designator) and emits a `Designated` node carrying the designator and the
value. `ClangTranslator.initializerList`'s **array** branch takes the value from
`in.node("value")` — good — but stores it at the **positional** index `i`, not at the
designator's index. `arr[1] = 10` is stored at index 0 and `arr[4] = 40` at index 1.

**What the analysis would wrongly conclude.** `arr[1]` reads 40 (the source says 10) and
`arr[4]` reads an element that was never written; the whole expression's value is wrong. The
*struct* branch of `initializerList` does use the designator's name to resolve the field ordinal,
so the loss is specific to array designators.

### S8. A default argument is passed as `0` at the call site (C++)

**Source.** `features2/cxx/cpp98_default_arg.cpp`:

```cpp
int f(int a, int b = 2) { return a + b; }
int g(void) { return f(1) + f(1, 3); }
```

**What the frontend produces.** The worker has no branch for a default-argument cursor. The
value the compiler inserts at the call site arrives as an `UNEXPOSED_EXPR` with no children,
which `clang_worker.translate_expr` turns into an `Implicit` node; `ClangTranslator.expressionInner`
lowers `"Implicit"` to an opaque constant `0` with the comment *"compiler-inserted value lowered
to an opaque constant"*.

**What the analysis would wrongly conclude.** `f(1)` is analysed as `f(1, 0)`, so the function's
result is 1 instead of 3 — a wrong constant that propagates into every arithmetic fold
(`ClangTranslator.binary` folds two constants). If the default is a *size* or a *length* — the
common case for buffer APIs — the analysis concludes the buffer is used with length 0, so an
over-read of the default size is missed entirely.

### S9. Implicit conversions are transparent: a narrowing conversion is invisible (C / C++)

**Source.** `char c = (char) 300;` or, without a cast, `char c = 300;`

**What the frontend produces.** In the `UNEXPOSED_EXPR` branch of `clang_worker.translate_expr`,
a wrapper whose type differs from its operand's is treated as a conversion. `clang_worker.cast_name`
returns `"implicit"` for anything that is not an array-to-pointer or function-to-pointer decay, and
for `"implicit"` the worker **returns the operand with its type rewritten** — no `Cast` node is
emitted. `ClangTranslator.cast` only emits a `TacInstruction.Cast` for a *named* cast.

**What the analysis would wrongly conclude.** The conversion itself is not in the TAC. The
constant `300` keeps the value 300 while its type is rewritten to `char` (size 1) — a value that
does not fit its own type. A truncation / narrowing-overflow check has nothing to fire on, and
the declared type of the variable now contradicts the value it holds.

### S10. Field ordinals are resolved by name against a layout that lacks inherited and bit-field information (C++)

**Source.**

```cpp
struct Base { int a; };
struct Derived : Base { int b; };
void f(Derived *d) { d->a = 1; d->b = 2; }
```

**What the frontend produces.** `clang_worker._harvest_one` records a record's **own**
`FIELD_DECL` children only, so the harvested layout of `Derived` is `{b}` — the base's field `a`
is not in it. `ClangTypeMapper.fieldOrdinalOf` then fails for `a` and returns `-1`, and
`ClangTranslator.memberAccess` / `assignment` fall back to **index 0** with the comment
`"field a: ordinal unresolved, using 0"`. The same happens for a member of an anonymous
struct/union (C11) and for a bit-field member, whose width is not recorded at all.

**What the analysis would wrongly conclude.** `d->a = 1` is analysed as a write to field 0 —
which in `Derived`'s layout is `b`. The write lands on the wrong member, and the read of `a`
returns `b`'s value. The bit-field case loses the field width, so a value that does not fit the
field (`s.a = 9` into a 3-bit field) is stored untruncated, and the harvested field list
(3 fields x 4 bytes) contradicts the struct's own recorded size (4 bytes for
`features2/c/c90_bitfields.c`).

### S11. A template specialisation is analysed with the generic template's layout (C++)

**Source.** `template <class T> struct Box { T v; int n; }; template <> struct Box<int> { int v; };`

**What the frontend produces.** `clang_worker._harvest_one` keys the record table by **name
only** (`out[name] = …`, and it returns early when the name is already present), and
`ClangTypeMapper.harvest` / `record` look the layout up by name. The primary template and its
specialisation share the name `Box`, so only one of the two layouts is in the table — the first
one harvested wins.

**What the analysis would wrongly conclude.** Every use of `Box<int>` is analysed with the
generic layout's field list: the field ordinals of the specialisation point at the generic
template's fields, so the wrong member is read and written, and the specialisation's own size is
never used.

### S12. `dynamic_cast` is an unconditional cast (C++)

**Source.** `if (Derived *d = dynamic_cast<Derived *>(base)) { d->field(); }`

**What the frontend produces.** `clang_worker.translate_expr` groups all six cast kinds into one
branch and emits `Cast` with `cast="explicit"`. `ClangTranslator.cast` emits a plain
`TacInstruction.Cast`. The runtime type check — and the null result it produces on failure — is
not modelled.

**What the analysis would wrongly conclude.** The cast is assumed to succeed. The subsequent
`d->field()` is analysed as a valid access, so a null-pointer dereference through a failed
`dynamic_cast` is not detected.

### S13. The operand of `throw` and of `noexcept(expr)` is dropped (C++)

**Source.** `throw new std::runtime_error("x");` / `if (noexcept(f())) { … }`

**What the frontend produces.** In `clang_worker.translate_expr`, the `CXX_THROW_EXPR` branch
calls `translate_expr` on the operand and **discards the returned node**; the expression itself
becomes `IntLit 0`. The `CXX_UNARY_EXPR` branch (`noexcept(expr)`) does the same and becomes
`IntLit 1`.

**What the analysis would wrongly conclude.** The allocation and the constructor call in the
`throw` never reach the TAC — a leak checker sees nothing, and a tainted value that is thrown is
not tracked. For `noexcept(f())`, the call `f()` is likewise absent: the expression's side
effects and its taint are gone.

**Additional uncertainty on `noexcept`.** `clang_worker._is_type_trait` falls back to
`cursor.kind.value == _KIND_TYPE_TRAIT` (136) when the leading token is not one of
`sizeof` / `alignof` / `_Alignof` / `__alignof__`. If the binding reports `noexcept(expr)` under
that same kind 136 — which the comment on the `CXX_UNARY_EXPR` branch asserts it does — then
`_is_type_trait` claims it *before* the `CXX_UNARY_EXPR` branch is reached, and `noexcept(p)`
becomes a `SizeOf` whose value is the **size of the operand's type** (8 for a pointer) rather
than a boolean. The `CXX_UNARY_EXPR` branch would then be unreachable. Either way the operand is
lost; the value differs. This needs a live check against the binding.

### S14. `new` never calls the constructor, and placement `new` is a plain allocation (C++)

**Source.** `auto *p = new (buf) T(tainted);`

**What the frontend produces.** `clang_worker.translate_expr` turns `CXX_NEW_EXPR` into a `New`
node whose `args` are the children that are not the type reference — for a placement new the
placement pointer is just another "argument". `ClangTranslator.expressionInner` emits a single
`TacInstruction.Alloc` with those arguments and **never calls the constructor**.

**What the analysis would wrongly conclude.** The allocated object is a fresh allocation of the
right type, so a heap checker believes the memory is new — even when the object was constructed
*in place* over an existing buffer, which is exactly the case where a stale-pointer or
double-free bug lives. The constructor's own body, which may sanitise or initialise the object,
never runs in the TAC either, so an uninitialised-member read inside the constructor is invisible.

### S15. Virtual dispatch is not modelled (C++)

**Source.** `features2/cxx/cpp98_virtual_pure.cpp`: `feat_cpp98_base *p = new feat_cpp98_derived(); int r = p->value();`

**What the frontend produces.** `clang_worker.translate_expr` turns a member access into a
`Member` node carrying the field/method **name** and the `->` flag; `ClangTranslator.call` binds
a member call to `TacConst(calleeNode.str("name"))` — the name alone. The `isVirtual` flag that
`clang_worker._translate_function` computes is never read by the Java side.

**What the analysis would wrongly conclude.** `p->value()` is bound to `feat_cpp98_base::value`,
not to the override in `feat_cpp98_derived`. The derived implementation's body is never reached
through this call, so a bug that only the override has is missed; conversely, a bug in the base
implementation is attributed to code the program never runs.

### S16. Overload resolution at the call site is by name only (C++)

**Source.** `void f(int); void f(char *); f("x");`

**What the frontend produces.** `ClangTranslator.function` names a TAC function by its leaf name
plus the enclosing class (`parent + "::" + bare`); the *parameter types* enter only the mangled
name (`TacFunction.computeMangledName`). The call site emits `TacInstruction.Call` with the
callee as a bare name string.

**What the analysis would wrongly conclude.** Within the translation unit the call cannot be
bound to one overload: the consumer has to match the argument types against the candidate
definitions. When the argument's type is itself imprecise — a `TacType.UNKNOWN` from an
unmodelled type, or an implicit conversion that the worker made transparent (S9) — the wrong
overload can be selected, and the analysis of the callee's body is then the analysis of the
wrong function.

### S17. An enum's range is the full `int` range and its signedness is lost (C / C++)

**Source.** `enum class E : unsigned char { a = 255 };` and, more commonly, any `enum` whose
underlying type is unsigned.

**What the frontend produces.** `clang_worker.encode_type` computes `signed =
_type_is_signed(decl.type)`; `decl.type` for an enumeration has the `ENUM` kind, which is not in
`clang_worker._UNSIGNED_KINDS`, so **`signed` is always true**. The Java side does not read it
at all: `ClangTypeMapper.toTac`'s `"enum"` case builds
`new TacType.Enum(t.name(), Integer.MIN_VALUE, Integer.MAX_VALUE, size(t, 4))` — the full signed
`int` range, whatever the real underlying type is.

**What the analysis would wrongly conclude.** A value stored in an unsigned enum is range-checked
against a signed range, and an unsigned enum whose underlying type is `unsigned char` is given
a 1-byte size but a +/-2^31 range — an internally inconsistent type. A conversion or an overflow
check on an enum value reaches the wrong conclusion in both directions.

### S18. `delete[]` and `delete` are indistinguishable, and the destructor is never called (C++)

**Source.** `delete[] buf;` where `buf` was `new int[10]`.

**What the frontend produces.** `clang_worker.translate_expr` emits `Delete` with `isArray`
computed from the operand's type; `ClangTranslator.expressionInner`'s `"Delete"` case reads only
the operand and emits a `TacInstruction.Free`. The `isArray` flag is dropped, and no destructor
call is emitted for `delete` either.

**What the analysis would wrongly conclude.** A mismatched-deallocation check cannot tell
`delete[]` from `delete`, so a `new[]`/`delete` mismatch is not detected. The destructor of a
deleted object never runs in the TAC, so a destructor that releases a resource is invisible to
the leak analysis.
---

## 6. C-only constructs

The frontend has **one** AST schema and **one** translator for both languages. The language only
reaches the parse: `ClangRequest.language` -> `ClangSidecar` -> the `"lang"` field of the sidecar
payload -> `AstTranslationUnit.language()`, and **nothing reads `language()`** afterwards. There is
no C-specific and no C++-specific node kind, no C-specific and no C++-specific `TacType`, and no
C-specific and no C++-specific lowering path.

So the honest answer to "does the frontend model them as distinct?" is: **no, except where the
libclang cursor kind itself is distinct** — and then only by accident of the cursor tree, not by
design.

| C-only construct | modelled as distinct? | evidence (file + symbol) | note |
| --- | --- | --- | --- |
| `_Bool` (C99) vs `bool` (C23/C++) | no — both are `{"t":"bool"}` | `clang_worker._PRIM_SPEC`; `ClangTypeMapper.toTac` | one `TacType.Primitive(BOOL)` for both spellings |
| `restrict` | no — dropped | `clang_worker.encode_type` emits no qualifier tag | the C99 restrict qualifier has no representation |
| `_Alignas` / `_Alignof` (C11) | partly — by the *token spelling* only | `clang_worker._TYPE_TRAIT_TOKENS` lists `_Alignof`; `_Alignas` only appears as `ALIGNED_ATTR` in the expression path | the C spellings are recognised by their token, not by a C-specific kind; the C++ spellings `alignas` / `alignof` are in the same list, so the two are conflated |
| `_Generic` (C11) | yes — its own cursor kind | `clang_worker.translate_expr` `GENERIC_SELECTION_EXPR` | the only C construct with a dedicated branch; the association is chosen by type *spelling* comparison |
| `_Atomic T` | no — dropped (type unknown) | `clang_worker.encode_type` has no `_TK.ATOMIC` branch | `TacType.Atomic` exists in the IR but is never produced |
| `_Static_assert` (C11) vs `static_assert` (C11/C++11) | no — the same `STATIC_ASSERT` kind | `clang_worker.translate_decl` | the C and the C++ spellings share one branch |
| `_Noreturn` | no — dropped | `clang_worker._translate_function` reads no function attributes | the "does not return" property is not modelled, so a call's noreturn-ness is unknown |
| `_Thread_local` (C11) vs `thread_local` (C++11) | no — both dropped | `clang_worker.storage_of` | a thread-local variable is an ordinary global in the TAC |
| `_Complex` / `_Imaginary` | yes — a dedicated type tag | `clang_worker.encode_type` `complex`; `ClangTypeMapper.toTac` | the C++ `std::complex` template has **no** representation (S: 4.5) |
| variable-length array (C99) | yes — a distinct `TypeKind` | `clang_worker._array_kinds` includes `VARIABLEARRAY` | but the *length* is lost (S6) |
| K&R function definition (C89) | yes — `FUNCTIONNOPROTO` | `clang_worker.cast_name` references `_TK.FUNCTIONNOPROTO`; `encode_type` does not handle it | the function type becomes `unknown` |
| flexible array member (C99) | partly — `INCOMPLETEARRAY` | `clang_worker.encode_type` | the member's length is unknown -> a zero-length array |
| compound literal (C99; a GNU extension in C++) | yes — `COMPOUND_LITERAL_EXPR` | `clang_worker.translate_expr` | same branch for both languages |
| designated initialiser (C99; C++20) | yes — the same `_designated_init` path | `clang_worker._designated_init` | the same code path serves C99 and C++20; the array-designator bug (S7) hits both |
| `__attribute__((…))` (GNU) | partly — `UNEXPOSED_ATTR` / `ALIGNED_ATTR` in the *expression* path only | `clang_worker.translate_expr` | an attribute on a *declaration* is not handled |
| `__func__` / `__FUNCTION__` | no — an ordinary identifier | no special branch | a reference to it is a `Ref` to a builtin |
| statement expression `({ … })` (GNU) | no — dropped | no `GNU_EXPR` branch | — |
| `_BitInt` (C23) | no — dropped | `clang_worker._PRIM_SPEC` | the type is `unknown` |
| `typeof` (C23) | partly — by the token spelling only | `clang_worker._TYPE_TRAIT_TOKENS` does not list `typeof` | the *type* use works through `cursor.type`; the *expression* use is dropped |

## 7. C++-only constructs

| C++-only construct | modelled as distinct? | evidence (file + symbol) | note |
| --- | --- | --- | --- |
| class / struct with member functions | partly | `clang_worker.translate_decl` -> `Record`; `ClangTypeMapper.record` | a `class` becomes a `TacType.Struct` exactly like a C struct; the record's `kind` survives only in the AST |
| access specifiers | no — dropped | no branch in `clang_worker.translate_decl` | `CXX_ACCESS_SPECIFIER` children are ignored |
| inheritance / base classes | partly — the AST carries them, the TAC does not | `clang_worker.translate_decl` fills `bases`; `ClangTranslator.record` ignores `bases` | no base in the hierarchy, no inherited fields (S10) |
| virtual / pure virtual / override / final | no — dropped | `isVirtual` is computed and never read; no branch for `override` / `final` | no virtual dispatch (S15) |
| member function | yes — `CXX_METHOD` | `clang_worker.translate_decl` | the method is qualified `Class::method` |
| constructor / destructor | yes — `CONSTRUCTOR` / `DESTRUCTOR` | `clang_worker.translate_decl` | the destructor is never called by `delete` (S18) |
| operator overload | partly | `clang_worker.translate_decl`; `ClangTranslator.call` | the method keeps its `operator+` spelling; the overload set is not resolved at the call site (S16) |
| conversion operator | partly | `clang_worker.translate_decl` (`CONVERSION_FUNCTION`) | a *use* of it is an implicit conversion, which is transparent (S9) |
| `explicit` | no — dropped | no branch | a `explicit` constructor is callable exactly like a non-`explicit` one in the TAC |
| `= default` / `= delete` | no — dropped | `clang_worker._translate_function` | a deleted function is lowered as an ordinary empty function |
| `friend` | no — dropped (invisible) | no `FRIEND_DECL` branch -> `UnknownDecl` -> ignored | the loss leaves no marker at all |
| local class | no — dropped (marker) | no `CLASS_DECL` case in `clang_worker.translate_stmt` | the class and its methods are lost |
| nested class | partly | `clang_worker.translate_decl` (the `parent` is the inner class only) | a nested class's method is qualified `Inner::method`, not `Outer::Inner::method` |
| namespace | yes — `NAMESPACE` | `clang_worker.translate_decl`; `ClangTranslator.namespace` | the qualified name is built by `TacBuilderContext.currentNamespace` |
| `using` declaration / directive / alias | no — dropped | `clang_worker.translate_decl` -> `Using` with an empty `target`; `ClangTranslator` ignores `Using` | the target and the directive's effect are lost |
| inline namespace | no — the "inline" property is dropped | `clang_worker.translate_decl` | its members are qualified although C++ says they are also visible unqualified |
| `extern "C"` | partly — a dedicated kind | `clang_worker.translate_decl` -> `Linkage` | the `spec` is ignored, but the wanted effect (no mangling) holds |
| function / class template | yes — `FUNCTION_TEMPLATE` / `CLASS_TEMPLATE` | `clang_worker.translate_decl` | the pattern only; the instantiations are not exposed by libclang (a documented limit: `ClangTranslator.template` emits a diagnostic) |
| template specialisation | no — it is an ordinary record whose name collides | `clang_worker._harvest_one` keys the record table by name | the generic layout wins (S11) |
| template parameter (type / non-type / pack) | no — dropped | `clang_worker.translate_decl` skips `TEMPLATE_TYPE_PARAMETER`; a non-type parameter has no branch | — |
| concept / `requires` clause | no — dropped | no branch for a concept declaration | — |
| `new` / `delete` | yes — `CXX_NEW_EXPR` / `CXX_DELETE_EXPR` | `clang_worker.translate_expr` | the constructor is not called; `delete[]` == `delete` (S14, S18) |
| placement `new` | no | same branch | the placement pointer becomes an ordinary "constructor argument" (S14) |
| `throw` / `try` / `catch` | partly — `CXX_THROW_EXPR` / `CXX_TRY_STMT` | `clang_worker.translate_expr` / `translate_stmt` | the try region is erased (S1); the `throw` operand is dropped (S13) |
| `noexcept` (operator and specifier) | partly | `clang_worker.translate_expr` `CXX_UNARY_EXPR`; the specifier is not read | the operand is dropped (S13) |
| exception specification (`throw(X)`) | no — dropped | no branch | — |
| lvalue / rvalue reference | yes — `lref` / `rref` tags | `clang_worker.encode_type` | `TacType.Reference` exists, but the aliasing is not modelled (the reference is a copy) |
| `auto` (C++11) vs `auto` (C23) | no — conflated | the deduced type arrives through `cursor.type` in both cases | — |
| `decltype` / `decltype(auto)` | partly | the resolved type arrives through `cursor.type` | — |
| lambda | yes — `LAMBDA_EXPR` | `clang_worker.translate_expr` | the capture list is *inferred*; the mode and the init-capture are lost (S5) |
| range-based `for` | yes — `CXX_FOR_RANGE_STMT` | `clang_worker.translate_expr` | lowered as a single-iteration `if` (S3) |
| `constexpr` / `consteval` / `constinit` | no — dropped as a flag | `clang_worker.storage_of` | a `constexpr` function is an ordinary function |
| `nullptr` | yes — `CXX_NULL_PTR_LITERAL_EXPR` | `clang_worker.translate_expr` | lowered to the integer `0` |
| `static_assert` | yes — `STATIC_ASSERT` | `clang_worker.translate_decl` | shared with C |
| `typeid` | no — dropped | no `CXX_TYPEID_EXPR` branch | — |
| `dynamic_cast` | yes — a cast kind, but modelled as an unconditional cast | `clang_worker.translate_expr` | the runtime check is lost (S12) |
| `static_cast` / `reinterpret_cast` / `const_cast` / functional cast | yes — dedicated kinds | `clang_worker.translate_expr` | all four are lowered to the same `Cast(explicit)` |
| `mutable` | no — dropped | `clang_worker.storage_of` | — |
| `thread_local` | no — dropped | `clang_worker.storage_of` | shared with C's `_Thread_local` |
| `char16_t` / `char32_t` | yes — but conflated with C | `clang_worker._PRIM_SPEC` | in C they are typedefs, in C++ distinct types; the frontend cannot tell |
| `char8_t` (C++20) | no — dropped | `clang_worker._PRIM_SPEC` | — |
| `wchar_t` | yes — but conflated with C | `clang_worker._PRIM_SPEC` | in C++ it is a distinct type |
| structured binding (C++17) | no — dropped | no branch | the bindings are not declared |
| fold expression (C++17) | no — dropped | no branch | — |
| CTAD (C++17) | no | no branch | — |
| designated initialiser (C++20) | yes — the same path as C99 | `clang_worker._designated_init` | same array-designator bug (S7) |
| `constinit` / `consteval` | no — dropped | no branch | — |
| concepts / `requires` | partly — `REQUIRES_EXPR` only | `clang_worker.translate_expr` | the expression is lowered to the constant `1`; the requirement body is not executed |
| coroutine (C++20) | partly — the body is recovered from the `UNEXPOSED_STMT` wrapper | `clang_worker._translate_function` | the coroutine machinery itself (`co_await`, `co_yield`) is not modelled |
| explicit object parameter / deducing `this` (C++23) | no — dropped | `clang_worker._translate_function` | — |
| multidimensional `operator[]` (C++23) | no — the overload is a method like any other | `clang_worker.translate_decl` | — |

**Summary of the C / C++ distinction.** Of the constructs that exist in only one of the two
languages, the frontend models as distinct only those that libclang gives a *distinct cursor or
type kind* (`_Generic`, `_Complex`, `CXX_NEW_EXPR`, `CXX_TRY_STMT`, `LAMBDA_EXPR`,
`CXX_FOR_RANGE_STMT`, `NAMESPACE`, `LINKAGE_SPEC`, `CLASS_TEMPLATE`, …). Every construct that is
a *spelling or a semantic property* rather than a separate kind — `restrict`, `const`,
`volatile`, `thread_local`, `constexpr`, `mutable`, `explicit`, `override`, `final`, `inline`,
`inline namespace`, `friend`, `using`, access specifiers, `noexcept` as a specifier — is dropped
or conflated, and C and C++ are indistinguishable in the TAC.

---

## 8. Unknowns and risks

1. **The reduced binding's actual kind names are unknown in this environment.** The PyPI
   `libclang` binding is not installed here (`import clang.cindex` fails for both
   `C:\Python314\python.exe` and `D:\development\anaconda3\python.exe`), so the set of
   `CursorKind` / `TypeKind` names the binding actually defines could not be enumerated. Because
   `_KindProxy` turns a missing name into a never-matching sentinel, **every branch listed in
   section 1 is conditional on the binding defining that name**. The branches most at risk are
   the ones whose *absence* would silently degrade a construct rather than drop it:
   `CXX_TRY_STMT` (would become an `UnknownStmt` instead of an erased region), `CXX_UNARY_EXPR`
   (see finding S13), `ALIGNED_ATTR`, `UNEXPOSED_ATTR`, `OBJC_STRING_LITERAL`, `GNU_NULL_EXPR`.
2. **The libclang child order for an init-statement is not verified here** (finding S4). It needs
   one live parse of `features2/cxx/cpp17_if_init.cpp` and `features2/cxx/cpp17_switch_init.cpp`.
   The same applies to the `CXX_FOR_RANGE_STMT` child order.
3. **`noexcept`'s cursor kind is uncertain** (finding S13): either it shares kind 136 and the
   `CXX_UNARY_EXPR` branch is unreachable, or it has its own kind and the operand is dropped.
4. **How the binding reports qualified types is uncertain.** libclang's C API has no
   `const` / `volatile` type kind, so `const int` most likely arrives as an ordinary `int` — the
   qualifier is simply not visible to `clang_getTypeKind`, and `encode_type` never asks about
   qualifiers. If the binding instead reports a distinct "unexposed"/qualified kind, the result
   is worse (`{"t":"unknown"}` instead of `{"t":"int"}`). Either way the qualifier is lost; the
   difference is whether the *base* type survives.
5. **The corpus demands `full` for constructs the frontend gets wrong.** `features2/manifest.tsv`
   asks for the `full` tier for `CPP98.TRY_CATCH_THROW`, `CPP17.IF_INIT`, `CPP17.SWITCH_INIT`,
   `CPP11.RANGE_FOR`, `CPP14.LAMBDA_INIT_CAPTURE`, `CPP98.DEFAULT_ARG`, `CPP98.VIRTUAL_PURE`,
   `CPP98.FRIEND`, `CPP98.ACCESS`, `C99.VLA`, `C99.DESIGNATED_INIT`, `C90.BITFIELDS`,
   `C11.ATOMIC` and `C90.QUALIFIERS`. `features2/gaps.tsv` records no `clang` gap for any of
   them. The gate cannot see these losses, because
   `R618FeatureMatrix.level` is driven by *symbol reachability* plus a `bodyNonEmpty` flag that
   the implicit `Return` always satisfies, plus degradation markers that the worker emits for
   expressions and statements but **not** for declarations and **not** for the erased `try`.
6. **A dropped declaration is completely invisible.** `clang_worker.translate_decl` returns
   `UnknownDecl` without the cursor kind, and `ClangTranslator.declaration` returns on
   `UnknownDecl` without a comment. `friend`, a non-type template parameter, a concept, and any
   other declaration without a branch leave no trace in the TAC, the diagnostics or the
   coverage matrix.
7. **`_KIND_IMPLICIT_CAST = 120` is dead code** in `clang_worker.py`. It documents an intended
   numeric workaround for the missing `IMPLICIT_CAST_EXPR` name that was never wired in; the
   implicit-cast handling that exists is the type-difference heuristic (S9).

## 9. Suggested next steps (in impact order)

1. **Verify S4 against a live parse** (one `clang_worker` run over
   `features2/cxx/cpp17_if_init.cpp` and `features2/cxx/cpp17_switch_init.cpp`, dumping the
   cursor children of the `IF_STMT` / `SWITCH_STMT`). If the init-statement is indeed visited
   first, the `IF_STMT` / `SWITCH_STMT` branches of `translate_stmt` must select their children
   **by kind**, not by position — the same fix style `_for_slots` already uses for `for`.
2. **Stop erasing the `try` region.** `translate_stmt`'s `CXX_TRY_STMT` branch should lower the
   try body and the handler bodies (a `try` has no control-flow effect on the TAC beyond the
   handlers), instead of returning an empty `Compound`.
3. **Fix the array length.** `translate_decl`'s `VAR_DECL` branch should carry the *expression*
   bound of a VLA (not just an `INTEGER_LITERAL`), and `ClangTypeMapper.toTac` should map an
   unknown length to "unknown" rather than to `0`. Today every VLA and every `int a[] = {…}` is
   a zero-length array, which is a false-positive generator (S6).
4. **Fix the designated array initialiser.** `ClangTranslator.initializerList`'s array branch
   must use the designator's index, not the positional index (S7).
5. **Carry the default argument.** The worker needs a branch for the default-argument cursor so
   the call site sees the declared default instead of `0` (S8).
6. **Make the range-for a loop.** `ClangTranslator.rangeForStatement` should lower the range as a
   loop over the container's elements, or at least mark the body as a loop body with an
   unknown trip count, rather than as a single-iteration `if` (S3).
7. **Make dropped declarations visible.** `translate_decl` should put the cursor kind into the
   `UnknownDecl` node (as it already does for `Unknown` / `UnknownStmt`), and
   `ClangTranslator.declaration` should emit an "unhandled declaration" marker for it. Without
   this, `friend`, concepts and template parameters vanish silently.
8. **Make the coverage gate able to see an erased body.** `R618FeatureMatrix.meaningful` should
   not count the implicit `Return` that `TacBuilderContext.exitFunction` emits — otherwise the
   "EMPTY" tier can never fire for a function whose body was dropped, and the eleven constructs
   the manifest demands `full` for stay silently wrong.
9. **Record the capture mode and the init-capture** in `clang_worker._lambda_captures`, and
   pass a by-reference capture as a reference rather than as a copy (S5).
10. **Read the flags that are already computed but discarded**: `isVirtual`, the `variadic` flag,
    the enum's `signed` flag, the `isArray` flag on `Delete`, the `bases` list, and the `target`
    of a `Using`. Each is one line of work and removes one class of wrong answer.

---

*Audit produced by reading the sources listed in section 0. No repository file was modified; the
only file written is this report. Nothing was executed: the PyPI `libclang` binding is not
installed in this environment, so no live parse was possible and the findings marked
"runtime-dependent" above are the ones that still need one.*