# TAC IR expressiveness audit — can this three-address-code IR faithfully express C and C++ semantics?

Scope: `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/**` (the IR, the CDT-based translators, the text codec).
Method: read every IR record and every lowering path; classify each C/C++ construct as **yes** (the IR
represents the semantics faithfully), **approximated** (a node exists but the semantics are weakened), or
**no** (the construct has no representation or is silently erased). A "node exists" was never accepted as
evidence of faithful representation — the lowering path had to preserve the semantics.

Citations are `file path` + `symbol name` only. Line numbers are deliberately omitted because the code
changes.

Two separate frontend paths target this IR: the CDT-based one in `fathom-tac` (audited here) and a
Clang-based one in `fathom-clang` (`ClangTranslator`). Where a statement below is about the CDT path, it is
marked as such; the IR-level conclusions apply to both.

---

## Instruction set

38 instruction records are permitted by `TacInstruction`. The `produced by` column names the symbol that
constructs the record in the CDT translator path. "**never constructed**" means no `new TacInstruction.X`
call exists anywhere in the repository (verified by a repository-wide search) — the node exists in the IR
but the frontend never emits it.

| opcode | meaning | produced by (symbol) |
|---|---|---|
| `Assign` | plain value copy / SSA definition (`t = s`) | `ExpressionTranslator.translateAssign`, `ExpressionTranslator.translateIncDec`, `ExpressionTranslator.translateCompoundAssign`, `InitializerTranslator.apply`, `InitializerTranslator.applyList`, `DeclarationTranslator.translateEnum`, `Mem2Reg.run` |
| `Alloca` | stack slot for an aggregate: `target = alloca T, name` | `DeclarationTranslator.translateSimpleDecl` (via `needsAlloca`), `TacBuilderContext.alloca` |
| `BinaryOp` | binary operator application | `ExpressionTranslator.translateBinary`, `ExpressionTranslator.translateCompoundAssign`, `ExpressionTranslator.translateIncDec`, `ExpressionTranslator.translateFold` |
| `UnaryOp` | unary operator application | `ExpressionTranslator.translateUnary` |
| `Cast` | value conversion to `targetType` | `ExpressionTranslator.translateCast` |
| `Load` | read memory at `address` | `ExpressionTranslator.translateUnary` (deref), `ExpressionTranslator.translateField` (arrow), `ExpressionTranslator.translateAssign` (arrow write-back), `ExpressionTranslator.translateArray`, `TacBuilderContext.load` |
| `Store` | write `value` at `address` | `ExpressionTranslator.translateAssign`, `TacBuilderContext.store` |
| `GetElementPtr` | address arithmetic over a base with an index list | `ExpressionTranslator.translateArray`, `ExpressionTranslator.translateAssign` (array lvalue), `TacBuilderContext.gep` |
| `ExtractValue` | read an element out of an aggregate by ordinal | `ExpressionTranslator.translateField`, `TacBuilderContext.extractValue`, `TacBuilderContext.loadField` |
| `InsertValue` | write an element into an aggregate by ordinal | `ExpressionTranslator.translateAssign` (field lvalue), `TacBuilderContext.insertValue`, `TacBuilderContext.insertField` |
| `MemberLoad` | read a named struct member | **never constructed** |
| `MemberStore` | write a named struct member | **never constructed** |
| `ArrayLoad` | read an array element by base+index | **never constructed** |
| `ArrayStore` | write an array element by base+index | `InitializerTranslator.applyList` |
| `Call` | call a callee with an argument list | `ExpressionTranslator.translateCall`, `ExpressionTranslator.translateCtor`, `ExpressionTranslator.translateBinary` (pointer-to-member / unknown binop), `ExpressionTranslator.emitDtorCallForDelete`, `InitializerTranslator.applyConstructor` |
| `Invoke` | call that also has an unwind edge (`normalLabel` / `unwindLabel`) | **never constructed** |
| `Alloc` | C++ `new T(args)`; the type is a **string** `typeName` | `ExpressionTranslator.translateNew` |
| `Free` | C++ `delete p` (no type, no array/`[]` distinction) | `ExpressionTranslator.translateDelete` |
| `Fence` | memory fence with a `MemoryOrder` | **never constructed** |
| `AtomicLoad` | atomic read | **never constructed** |
| `AtomicStore` | atomic write | **never constructed** |
| `AtomicRMW` | atomic read-modify-write | **never constructed** |
| `AtomicCmpXchg` | atomic compare-exchange | **never constructed** |
| `VAStart` | begin variadic argument capture | **never constructed** |
| `VAArg` | read one variadic argument | **never constructed** |
| `VAEnd` | end variadic argument capture | **never constructed** |
| `VariadicCall` | call with a fixed/var argument split | **never constructed** |
| `Label` | standalone label marker | `TacBuilderContext.emitLabel` — **never called**; block labels live in `TacBasicBlock.label`, not in the instruction stream |
| `Goto` | unconditional jump to a block label | `StatementTranslator.translateIf`, `translateWhile`, `translateDo`, `translateFor`, `translateRangeFor`, `translateBreak`, `translateContinue`, `translateGoto`, `translateLabel`, `translateSwitch`, `translateTryBlock`, `ExpressionTranslator.translateConditional` |
| `Branch` | conditional jump: true label / false label | `StatementTranslator.translateIf`, `translateWhile`, `translateDo`, `translateFor`, `translateRangeFor`, `ExpressionTranslator.translateConditional` |
| `Return` | function return (value optional) | `StatementTranslator.translateReturn`, `DeclarationTranslator.translateFunction`, `TacBuilderContext.exitFunction` |
| `Switch` | multi-way dispatch on `condition` with `Case(value,label)` arms + a default label | `StatementTranslator.translateSwitch` |
| `LandingPad` | catch dispatch with `CatchClause(exceptionType, handlerLabel)` arms | **never constructed** |
| `Resume` | rethrow of a caught exception | **never constructed** |
| `Phi` | SSA merge point, one `Incoming(predecessorLabel, source)` per edge | `TacBuilderContext.seedBlockDefs`, `ExpressionTranslator.translateConditional` |
| `LoopPhi` | loop-header marker; **both incoming edges carry the same variable** (a no-op phi) | `StatementTranslator.emitLoopPhi` |
| `Nop` | no-op / statement separator | `StatementTranslator.translateExprStatement`, `StatementTranslator.translateFor` (step), `StatementTranslator.translate` (null statement), `TacBuilderContext.emitNop` |
| `Comment` | free-text annotation; the only carrier of "the frontend noticed something it cannot model" | `TacBuilderContext.emitComment` and ~25 call sites across the translators |

16 of the 38 records — `MemberLoad`, `MemberStore`, `ArrayLoad`, `Invoke`, `LandingPad`, `Resume`, `Fence`,
`AtomicLoad`, `AtomicStore`, `AtomicRMW`, `AtomicCmpXchg`, `VAStart`, `VAArg`, `VAEnd`, `VariadicCall`,
`Label` — are never emitted. These are precisely the records that would carry exception semantics, atomicity,
variadics, and named member access. `fathom-tac/docs/COVERAGE.md` claims `_Atomic T` lowers to
`TacType.Atomic` plus `AtomicLoad`/`AtomicStore`; the code contradicts this: those records are never
constructed and `TacType.Atomic` is never instantiated.

---

## Type model

`TacType` is a sealed interface with 14 permitted records: `Void`, `Primitive`, `Enum`, `Pointer`,
`Reference`, `Array`, `Struct`, `Union`, `Function`, `Vector`, `Complex`, `Atomic`, `Qualified`,
`MemberPointer`.

**Primitives.** `TacType.Primitive(PrimitiveKind, sizeBytes)` with 22 kinds (`BOOL` ... `BFLOAT16`).
Sizes come from `TargetConfig.sizeOf`, defaulting to the `TargetConfig.X86_64_LINUX` table. `char` is
modelled as signed by default (`DeclSpecTranslator.translateSimple`); `long` is modelled as 8 bytes
(LP64) regardless of the real target, which is wrong on LLP64.

**Pointers.** `Pointer(pointee, addrSpace)`; `addrSpace` is always 0 and `sizeBytes()` is hard-coded to 8.
There is no provenance, no `void*` distinctness beyond `Pointer(Void)`, no pointer-rank, and no
"points into" relation.

**References.** `Reference(referent)`, `sizeBytes()` hard-coded to 8. A C++ reference is therefore
indistinguishable from a pointer in the IR — both are just "a thing you can deref", and neither records
that a reference cannot be reseated or null.

**Arrays.** `Array(element, length)` — a fixed compile-time length. There is no unsized-array (`int a[]`),
no VLA, no multi-dimensional array (a 2-D array becomes `Array(Array(int,n),m)` in `TacType` but the
translator only ever produces one dimension), and no "bound is unknown" marker other than `length == 0`.

**Structs.** `Struct(name, fieldTypes, fieldNames, sizeBytes)`. The layout is an ordered field list with
**no offsets, no alignment padding, no bitfield widths, no access specifiers, and no base classes**. The
size is computed as the plain sum of member sizes in `TypeMapper.mapComposite` and `TypeMapper.mapLayout`,
so any real struct's reported size is wrong by its padding. Field identity is the *ordinal* in that list
(`TypeMapper.fieldOrdinalOf`); when the ordinal cannot be resolved the frontend falls back to `0`, which
makes every field of the aggregate alias field 0.

**Unions.** `Union(name, alternatives, sizeBytes)` — the alternatives are **types only, with no member
names**. `TypeMapper.fieldIndexOf` returns -1 for anything that is not a `Struct`, so every union member
access resolves to ordinal 0. Union member identity is therefore entirely absent.

**C struct vs C++ class.** **There is no distinction.** `DeclSpecTranslator.translate` maps a C
`IASTCompositeTypeSpecifier` and a C++ `ICPPASTCompositeTypeSpecifier` to the same `TacType.Struct`.
The only C++-specific information that survives is (a) the class *name*, (b) a single inheritance edge in
`TacProgram.classToParent`, and (c) `TacFunction.enclosingClass` for member functions. There is no
`virtual` flag, no vtable, no member-function table, no `this` type, no access control, no `friend`,
no `static`/`const` member-function distinction.

**Enums.** `Enum(name, minValue, maxValue, sizeBytes)`, size fixed at 4. There is no enumerator-name list
on the type, no scoped (`enum class`) flag, and no fixed underlying type (C++11 `enum X : uint8_t` is
explicitly not modelled, per the `TacType.Enum` docstring). Enumerator names and values live in a separate
side table, `EnumDeclInfo`, reachable only through `TacBuilderContext.recordEnumDecl`.

**Function types.** `Function(returnType, paramTypes, isVariadic, isNoexcept)`. `DeclaratorTranslator.wrapType`
builds these with the two-argument constructor, so **`isVariadic` and `isNoexcept` are always `false`** —
a variadic function's type does not say it is variadic.

**Function pointers.** `Pointer(Function(...))`. There is no distinct "function pointer" type and no way to
distinguish a call through a function pointer from a call through a data pointer.

**Typedefs.** There is **no typedef type variant**. A typedef is erased: `DeclarationTranslator.translateSimpleDecl`
records the alias in the `declaredTypes` side table (`TacBuilderContext.recordDeclaredType`) and
`TypeMapper.map` unwraps `ITypedef`. The IR therefore cannot distinguish `typedef int T;` from `int`.

**Qualifiers.** `Qualified(qualifiers, inner)` with `Qualifier.{CONST, VOLATILE, RESTRICT}`. `TypeMapper.map`
reads `isConst`/`isVolatile` off CDT's `IQualifierType` but passes `false` for restrict — `TypeMapper.wrap` is
called from exactly one place — so **`restrict` is never actually recorded**, despite the type existing and
`COVERAGE.md` claiming it is kept.

**Atomics / vectors / complex.** `TacType.Atomic`, `TacType.Vector`, `TacType.Complex` are never
instantiated anywhere in the repository. They are dead type nodes.

**Namespaces.** Only as strings: `TacFunction.qualifiedName` and `TacProgram.classToParent` keys.
`using namespace X;` and `using X::y;` lower to a `Comment` and nothing else
(`DeclarationTranslator.translateUsingDirective`, `translateUsingDeclaration`). There is no ADL, no
overload set, and no scope resolution.

**Lifetime.** Only `Alloca.staticLocal` (a boolean distinguishing a function-static aggregate from a
stack aggregate). There is no object lifetime, no construction/destruction ordering, no placement new,
no storage reuse.

---

## Operand model

`TacOperand` is sealed with exactly two cases: `TacOperand.TacVar` and `TacOperand.TacConst`. There is
**no third "memory" operand** — memory is reached by loading/storing through a `TacVar` that holds a
pointer.

**`TacVar(name, version, type, globalVersion)`** is the SSA variable. `version` is a per-function
monotonic counter; `globalVersion` is an optional cross-TU number (default -1). Two vars are equal iff
name, version, type and (when both are globally numbered) globalVersion match.

**`TacConst(value, type)`** carries a boxed `Object`: `Long`, `Double`, `Boolean`, `Character`, `String`,
`AddressOf`, or one of the two sentinels `TacConst.NULL` and `TacConst.UNINIT`. Notable gaps:
`parseDoubleLiteral` always produces a `Double`, so a `float` literal and a `double` literal are
indistinguishable in value; `long double` is not representable; there are no wide-string literal types
(`L"..."` is a plain `String`); `nullptr` is the untyped `NULL` sentinel rather than a typed null pointer;
and `this` is lowered to the plain string `"this"` (`ExpressionTranslator.translateLiteral`,
`lk_this`) — not a pointer to the receiver.

**Address-of.** `ExpressionTranslator.translateAddrOf` lowers `&lvalue` to a `TacConst` carrying a
`TacOperand.AddressOf(baseName, memberPath)`. This is a **constant naming a root object**, not a pointer
value that can flow through SSA. `&*p` collapses to `p`; an address that designates no named object
degrades to the string `"&?"`. Consequences: an address cannot be stored in a struct, passed through a
function, or compared; aliasing between `&x` and `&x[3]` is inferred by string matching on the base name
rather than by a points-to relation.

**SSA construction.** Three mechanisms cooperate:
- `TacBuilderContext.freshVersion` mints a new version and records it as the current definition.
- `TacBuilderContext.currentVersion` returns the visible definition, looked up in `currentDefs` (the
  current block's def state) and falling back to the function-level `versions` map.
- `TacBuilderContext.seedBlockDefs` runs when a block is opened: it takes the union of the predecessors'
  exit-def snapshots and, for every name whose predecessors disagree, emits a `Phi` at the top of the new
  block.

**`Mem2Reg`** (`Mem2Reg.run`) is *not* a mem2reg in the compiler sense. It has no dominance frontiers and
no phi placement. Concretely:
- It scans **per basic block**: within a block it tracks the last `Store` to an alloca and rewrites each
  `Load` to an `Assign` of that value.
- A `Load` with no preceding `Store` **in the same block** becomes `Assign(target, TacConst(UNINIT))`.
  A value written in a different block (e.g. set in an `if` arm, read after the merge) is therefore
  reported as an uninitialised read — a false CWE-457.
- Any use of the alloca other than `Load`/`Store`/`GetElementPtr` marks it as escaping
  (`Mem2Reg.recordUse`), so an address-taken or call-passed variable is not promoted.
- Array allocas are excluded on purpose so the bound survives; **struct and union allocas are not** and are
  promoted, losing the aggregate's storage identity.
- The `Alloca` is **deleted** when promoted, so the variable's stack allocation ceases to exist in the IR
  — which removes the evidence a stack-address-lifetime check (CWE-562) needs.
- The replacement value's type is `TacType.UNKNOWN` (`Mem2Reg.aType` explicitly gives up and returns
  `UNKNOWN`).

**Loop-carried values are not in SSA.** `StatementTranslator.emitLoopPhi` emits a `LoopPhi` whose two
incoming edges both carry the *same* variable — a deliberate no-op marker, documented in the method's own
docstring and in `LoopInfo`'s "Why not a real Phi node" section. And `TacBuilderContext.seedBlockDefs`
explicitly returns early (keeping the function-level "latest definition" state) when a predecessor is a
loop header (`loopHeaderLabels`). So a value written in a loop body and read at the top of the next
iteration is *not* merged; the read sees the pre-loop version.

**Address-taken variables** are not promoted (they escape) and their address is a name-string constant,
so there is no alias analysis, no points-to set, and no way to prove `p == &x`.

---

## Control-flow model

**Blocks.** `TacBasicBlock(label, instructions)` plus mutable successor/predecessor name lists.
**Functions.** `TacFunction` holds a label-to-block map, parameters, a return type, and side tables
(`enumTags`, `loopInfos`, `classFieldKeys`, `enclosingClass`, `ctorFirstAssignField`).
**Program.** `TacProgram` holds globals, functions, and side tables (`enumTags`, `classToParent`).

**CFG construction.** `TacCfgBuilder.build` snapshots the blocks in declaration order and then, for each
block, inspects its **last non-`Comment` instruction** to classify outgoing edges:
`Goto` -> one NORMAL edge; `Branch` -> two NORMAL edges; `Switch` -> one NORMAL edge per case plus one to
the default; `Invoke` -> one NORMAL (normal) and one UNWIND edge; `LandingPad` -> one NORMAL edge per catch
clause; `Return`/`Resume` -> one RETURN edge to the synthetic exit; **anything else** -> a NORMAL
fall-through to the next block in declaration order. Edge kinds are `NORMAL`, `UNWIND`, `RETURN`. There is
a single synthetic exit node.

Note that the CFG edges are derived from the **instruction stream**, while the `TacBasicBlock` successor /
predecessor lists are maintained **incrementally** by `TacBuilderContext.emit` (which wires `Branch`,
`Goto` and `Switch` targets) and `TacBuilderContext.wireEdge`. These are two separate notions of the same
graph and can disagree; `seedBlockDefs` (which decides phi placement) uses the incremental lists, while
`TacCfg` uses the derived ones.

**Statement lowering** (`StatementTranslator`):

| construct | lowering | faithful? |
|---|---|---|
| `if` / `if-else` | `Branch` to then/else, each arm `Goto`s the merge label, merge block opened | yes |
| `while` | `Goto` to a test block, `Branch(cond, body, exit)`, body `Goto`s back to the test | yes (structurally) |
| `do-while` | body block, `Goto` to a test block, `Branch(cond, body, exit)` | yes (structurally) |
| `for` | init, `Goto` to test, `Branch(cond, body, exit)`, body `Goto`s to a step block, step `Goto`s back to test | yes (structurally) |
| range-based `for` | `Goto` to a test block, then **`Branch(TacConst(1L), body, exit)`** — a constant-true condition; the step block only emits a `Comment` | **no** — the exit edge is dead and the iterator never advances, so the loop is infinite in the IR |
| `switch` | `Goto` to a dispatch block holding the `Switch`; each `case`/`default` opens its own block; the blocks are laid out in source order so fall-through is an ordering-based CFG edge | yes for fall-through; **no** for non-literal case values (`extractCaseValue` returns `0` for anything that is not an integer literal, so `case 'a':` and `case 1:` collapse onto the same value) |
| `goto` / labels | `Goto(rawSourceLabelName)`; the label statement opens a block with that name | yes, with the caveat that the label name is the raw C identifier and can collide with a generated label (`TacBuilderContext.newLabel` produces `<hint>_<n>`) |
| `break` | `Goto` to the innermost pushed break label | yes |
| `continue` | `Goto` to the innermost pushed continue label | **no** inside a `switch` nested in a loop: `translateSwitch` pushes `(exitLabel, exitLabel)`, so `continue` leaves the *switch* instead of continuing the *loop* |
| `return` | `Return(value)`; a fresh unreachable block is opened afterwards | yes |
| `throw` | **no branch at all** — `StatementTranslator.translate` has no `ICPPASTThrowStatement` case, so the statement becomes a `Comment` and the throwing call disappears | **no** |
| `try` / `catch` | `translateTryBlock` emits the try body, then each catch handler as **straight-line code**, with the comment "try: lowered as straight-line; exception edges omitted" | **no** |

**`&&` and `||` are not short-circuit.** `ExpressionTranslator.translateBinary` translates *both* operands
unconditionally and then emits a single `BinaryOp` with `LOGICAL_AND` / `LOGICAL_OR`, preceded by the
comment "short-circuit ... lowered to straight-line". There is no branch, no phi, and no conditional
evaluation of the right operand.

**`?:` is faithful.** `ExpressionTranslator.translateConditional` emits a `Branch`, translates each arm in
its own block, and joins them with a `Phi` — exactly the shape the `Phi` record exists for.

**Comma operator** is an `IASTExpressionList`: every element is translated in order (so side effects and
their instructions survive) and the last value is returned. Sequencing is preserved; the discarded
left-hand values are simply not bound.

**Compound assignment** (`a += b`) is lowered as `a = a op b`, but **only when the left-hand side is an
`IASTIdExpression`**. For any other lvalue, `translateCompoundAssign` falls back to `translateAssign`,
which produces `a = b` — the old value is dropped.

**Increment/decrement** on a non-identifier operand emits a fresh variable with **no defining instruction**
(`translateIncDec`), so any read of it observes an undefined value.

**Irreducible and multi-exit regions.** The IR itself *can* express them: edges come from terminators and
labels are free-form strings, so a `goto` into the middle of a loop produces a genuinely irreducible CFG,
and several `Return`s produce several RETURN edges into one exit. What the frontend **cannot** produce is
irreducibility from structured constructs — the translator only ever emits reducible, region-structured
CFGs — and it has no way to distinguish *which* `return` was taken, since there is a single synthetic exit.

**Exception unwinding is not a CFG edge.** The `Invoke`/`LandingPad`/`Resume` records and the `UNWIND` edge
kind exist and `TacCfgBuilder` understands them, but the translator never emits them.

---

## C semantics coverage

| construct | expressible? | evidence | consequence for an analyzer |
|---|---|---|---|
| arithmetic / relational / bitwise operators | yes | `ExpressionTranslator.translateBinary` -> `BinaryOp`; `BinaryOperator` has all 20 non-assignment operators | — |
| `&&` / `\|\|` short-circuit | **no** | `ExpressionTranslator.translateBinary`: "short-circuit ... lowered to straight-line"; both operands translated before the op is emitted | a null dereference guarded by `p && *p` is reported as a real dereference (FP); a tainted sink in the right operand is reported even when the left operand is false (FP); the `p != NULL && p->f == 5` shape loses the guard entirely |
| `?:` | yes | `ExpressionTranslator.translateConditional` -> `Branch` + `Phi` | — |
| comma operator | approximated | `ExpressionTranslator.translateList` — all elements translated in order, last value returned | sequencing preserved; the discarded left values are not bound (usually fine) |
| integer promotion / usual arithmetic conversions | approximated | `ExpressionTranslator.widenByArithmeticOperands` + `widerPrimitive`: widens to the *byte-size-wider* operand only, and only when CDT's inferred result type is `INT` | `short + short` stays `int` (correct), but `char`/`unsigned char` promotion, rank-vs-width ordering, and the "unsigned wins at equal rank" rule are approximated by size; `int + unsigned long` widens correctly, but `int8_t + uint8_t` does not promote to `int` |
| implicit conversions | approximated | `ExpressionTranslator.translateCast` fires only on an *explicit* cast node; implicit conversions rely on CDT's inferred expression type | a `double` assigned to an `int` keeps the `double` type on the `Assign` target -> integer-overflow/underflow checks reason about the wrong width |
| `sizeof` | approximated | `ExpressionTranslator.evaluateSizeof` evaluates at translation time; returns `0` when the size cannot be determined | `sizeof` of a VLA or of a runtime-sized object becomes `0` -> bound checks treat 0 as "unknown" and skip -> a real overflow is missed (FN) |
| `sizeof` of a type id | yes | `ExpressionTranslator.tryEvaluateTypeIdSizeof`, `DeclaratorTranslator.extractArrayLength` | — |
| pointer arithmetic `p + n` | approximated | `ExpressionTranslator.translateArray` / `translateAssign` -> `GetElementPtr` with a single index, `resultType = UNKNOWN` | no element size, no provenance, no "one past the end"; the magnitude of `p + n` is not recoverable from the IR, so out-of-bounds detection has to re-derive the bound from the array declaration rather than from the arithmetic |
| pointer difference `p - q` | approximated | same `BinaryOp` path; the result type is CDT's, usually `long` | no unit — the value is not "elements" but "bytes" as far as the IR is concerned; a pointer-difference sanity check would mis-scale |
| array decay `a` -> `a[0]` | approximated | `DeclarationTranslator.needsAlloca` keeps arrays as `Alloca` + `GetElementPtr`/`Load`; there is no explicit decay node | the array's identity survives only as an `Alloca` of an `Array` type; a decayed array pointer is indistinguishable from a pointer to its first element only by convention |
| array subscript read | yes | `ExpressionTranslator.translateArray` -> `GetElementPtr` + `Load` | — |
| array subscript write | yes | `ExpressionTranslator.translateAssign` -> `GetElementPtr` + `Store` | — |
| struct / union assignment (whole-aggregate copy) | approximated | `ExpressionTranslator.translateAssign` on a non-id lvalue -> `Assign(tmp, r)`; there is no memcpy-shaped node | a whole-struct copy is an opaque value copy; a taint analysis cannot tell which fields moved |
| struct field read / write | approximated | `ExpressionTranslator.translateField` / `translateAssign` -> `ExtractValue` / `InsertValue` by **ordinal**; `TypeMapper.fieldOrdinalOf` | field identity is an index, so field names are lost in the IR; when the ordinal cannot be resolved it falls back to `0`, aliasing every field of the aggregate |
| union member access | **no** | `TypeMapper.fieldIndexOf` returns -1 for a non-`Struct`; `TacType.Union` stores no member names | every union member aliases ordinal 0 -> a write through one member is seen as a write to all of them, and a read of member A returns member B's value |
| bitfields | **no** | no bitfield node; `TypeMapper.mapLayout` records whole member types; `docs/COVERAGE.md` lists bitfield as deferred | `s.flags & 0x1` reads the whole field; a write to one bitfield is modelled as a whole-field write -> wrong values and wrong taint granularity |
| enums | approximated | `TacType.Enum(name, min, max, size=4)`; `EnumDeclInfo` side table for names/values | the range is available but the enumerator names are not on the type; a fixed underlying type (`enum X : uint8_t`) is not modelled; the size is always 4 |
| `switch` | approximated | `StatementTranslator.translateSwitch` + `extractCaseValue` | fall-through is correct (ordering-based edge); non-literal case values all collapse to `0` -> the wrong arm is selected -> wrong path |
| `goto` / labels | yes | `StatementTranslator.translateGoto` / `translateLabel` | — |
| `break` / `continue` | approximated | `StatementTranslator.translateBreak` / `translateContinue` | `continue` inside a `switch` inside a loop leaves the switch instead of continuing the loop -> the rest of the loop body is unreachable in the CFG -> FN for everything after it |
| `do-while` | yes | `StatementTranslator.translateDo` | — |
| range-based `for` (C++ only) | **no** | `StatementTranslator.translateRangeFor` | infinite loop in the IR (see above) |
| variadic functions (`va_start`/`va_arg`/`va_end`) | **no** | `VAStart`/`VAArg`/`VAEnd` are never constructed; `DeclaratorTranslator.wrapType` builds `new TacType.Function(t, paramTypes)` so `isVariadic` is always `false` | a user wrapper around `vprintf` has its variadic argument acquisition invisible -> taint flowing into the wrapper's `va_arg` is lost (FN); the sink recogniser sees only the declared fixed parameters |
| variadic calls (`printf(fmt, tainted)`) | approximated | `ExpressionTranslator.translateCall` -> a plain `Call` with all arguments in one list | no fixed/var split, so a format-string check cannot tell which argument is the format and which are the data; argument promotion for `...` is not modelled |
| function pointers | approximated | `TacType.Pointer(Function(...))`; `ExpressionTranslator.translateCall` -> `Call(target, fn, args)` where `fn` is the translated callee expression | calling through a pointer yields `Call(target, load_N, args)` — the callee is a *loaded value*, not an address, so there is no target set to resolve; indirect-call resolution must be re-derived from the assignment site |
| direct calls | yes | `ExpressionTranslator.translateCall` -> `Call` | — |
| initializers (scalar) | yes | `InitializerTranslator.apply` -> `Assign` | — |
| initializers (brace list) | approximated | `InitializerTranslator.applyList` -> `ArrayStore` for array/pointer targets, `Assign` for everything else | the aggregate/array test is a **string** check on the type (`type.toString().contains("[")` / `contains("*")`); a struct-typed target's brace list degenerates to a whole-aggregate `Assign` of the last element |
| designated initializers | approximated | `InitializerTranslator.applyDesignated` uses the designator's **raw signature** as the field name and calls `TacBuilderContext.storeField` | if the raw signature is not the bare identifier, `fieldOrdinalOf` fails and the write falls back to ordinal 0 -> the designated initializer writes the wrong field |
| compound literals `(struct S){...}` | **no** | no dispatch case in `ExpressionTranslator.translateDispatch` -> the "unhandled expression type" path assigns the constant `0` | the literal's contents are erased; a taint source inside a compound literal is lost (FN) |
| storage classes: `static` | approximated | `DeclSpecTranslator.isStatic` -> `Alloca.staticLocal`; `DeclSpecTranslator.inferLinkage` -> `Linkage.INTERNAL` | only a boolean on the alloca and a linkage enum; `register`/`auto`/`thread_local` are not distinguished (`inferLinkage` maps only `sc_static` and `sc_extern`) |
| storage classes: `extern` | approximated | `DeclSpecTranslator.inferLinkage` -> `Linkage.EXTERNAL`; the global is registered by name only | no distinction between a definition and a declaration of the same external symbol |
| linkage | approximated | `TacProgram.Linkage` has 6 values but `inferLinkage` only ever returns `INTERNAL`/`EXTERNAL` | `WEAK`, `LINKONCE_ODR`, `COMMON`, `THREAD_LOCAL` are never produced |
| `typedef` | approximated | `DeclarationTranslator.translateSimpleDecl` (the `isTypedefSpec` branch) -> `recordDeclaredType` | the alias is erased; the IR cannot tell a typedef from its target type |
| VLA | **no** | `DeclaratorTranslator.extractArrayLength` folds only constant expressions, else returns `0` | the array length becomes 0 -> every bound check on that array is skipped (FN on real overflows); the runtime-allocated size is absent |
| `restrict` | **no** | `TypeMapper.map` passes `isRestrict = false` to `TypeMapper.wrap` (the only call site) | the qualifier is never recorded despite `TacType.Qualifier.RESTRICT` existing |
| `volatile` | approximated | `TypeMapper.wrap` -> `Qualified(VOLATILE, T)` | the qualifier is a type annotation only — there is no volatile load/store instruction, so a checker for redundant-volatile or volatile-modified-by-signal sees nothing |
| `_Atomic` | **no** | `AtomicLoad`/`AtomicStore`/`AtomicRMW`/`AtomicCmpXchg`/`Fence` are never constructed; `TacType.Atomic` is never instantiated | `_Atomic int x; x++;` is a plain load/add/store; a data-race or relaxed-ordering checker has nothing to match, and `__atomic_*` builtins are ordinary calls |
| `setjmp` / `longjmp` | **no** | no node; both are ordinary `Call`s | `longjmp` is modelled as returning to its call site, so the state after it is wrongly considered reachable; `setjmp`'s result is treated as an ordinary value, so a "returns twice" analysis is impossible |
| pointer provenance / one-past-the-end | **no** | `GetElementPtr` has no provenance field; `Pointer` has only a pointee and an address space | no way to distinguish `p+1` from `p+1000`; no out-of-bounds pointer arithmetic detection is possible from the IR alone |
| `goto` into a block | approximated | the IR supports it (free-form labels), but the translator's `TacBuilderContext` scope bookkeeping is block-ordered, so a jump into a scope does not restore that scope's bindings | variable shadowing across a `goto` is mis-resolved |

---

## C++ semantics coverage

| construct | expressible? | evidence | consequence for an analyzer |
|---|---|---|---|
| classes with data members | **no** | `DeclarationTranslator.translateClass` skips every non-`static` member declaration | a class field has **no definition site in the IR at all**; the only reason field taint works at all is the post-hoc heuristic in `DeclarationTranslator.r450PostTranslateFunction`, which reverse-engineers "the ctor's first field-like Assign" from the constructor's entry block |
| classes with member functions | approximated | member function *definitions* are translated as free functions; `TacFunction.enclosingClass` records the class | a member function's body is analysed without knowing it is a method; `this` is not a parameter |
| `this` | **no** | `ExpressionTranslator.translateLiteral` (`lk_this`) -> `TacConst("this")` — a plain string | the receiver is not an object; `this->field` cannot be tied to the instance, so field taint through `this` is lost and the "same logical field" identity has to be reconstructed by name matching |
| virtual functions / virtual dispatch | **no** | no vtable, no virtual flag, no overridable-set; `Call` carries only a callee operand | a call through a base pointer is a single `Call` to the statically named method; the overriding implementation is **never analysed** -> every vulnerability in a virtual method is a FN; interprocedural taint through a virtual call is also a FN |
| multiple inheritance | **no** | `TacProgram.registerClassParent` stores **one** parent per child (the last base overwrites) | the second base is invisible; the wrong field ordinal is used -> field taint attributed to the wrong field |
| single (non-virtual) inheritance | approximated | `TacProgram.classToParent` (child -> parent); `TypeMapper.fieldIndexOf`'s docstring states that inherited base-class fields resolve to -1 -> ordinal 0 | a base-class field access aliases ordinal 0 of the derived struct, i.e. it aliases an unrelated field |
| constructors / destructors | approximated | `DeclarationTranslator.translateFunction` detects ctor/dtor by leaf name; `ExpressionTranslator.emitDtorCallForDelete` synthesises a `Call` to `~Class` on `delete` | the ctor body is an ordinary function; the dtor call on `delete` is a synthetic call with **no arguments and no ordering guarantee** (the `Free` is emitted *before* the dtor call, the reverse of C++ order, per the method's own comment); member-initialisation order is not represented |
| member initialisation order (init-list) | **no** | `InitializerTranslator.applyConstructor` emits one `Call` to `"ctor#" + varName` with the arguments | the callee is a *synthesised* name, not the real constructor; initialisers run in one call, so a checker cannot see the declaration-order initialisation or the fact that base-class initialisation happens first |
| operator overloading | approximated | an overloaded `operator+` is an ordinary `Call` to a function named `operator+`; no overload set is recorded | overload resolution is not represented, so the wrong overload may be linked; a tainted argument to `operator+` may be attributed to a different overload than the one the compiler picks |
| implicit / user-defined conversions | **no** | `ExpressionTranslator.translateCast` fires only on explicit cast nodes; no conversion node exists | a converting constructor or a conversion operator is invisible -> the value's type in the IR may differ from the source type, and overload selection based on conversions cannot be checked |
| templates | approximated | `DeclarationTranslator.translateTemplate` lowers the inner declaration as if it were a concrete function | the template body is analysed **as a single instantiation**; template parameters look like ordinary variables; a bug that only fires for one instantiation is reported against the template, and bugs in other instantiations are neither found nor excluded |
| explicit template instantiation | **no** | `DeclarationTranslator.translateExplicitInst` -> a `Comment` only | an explicit instantiation is not linked to the template |
| exceptions (`try`/`catch`/`throw`) | **no** | `StatementTranslator.translateTryBlock` (straight-line, "exception edges omitted"); `throw` has no dispatch case at all | the catch handler becomes **reachable straight-line code** -> every finding inside a handler is an FP; the try body's post-call state is assumed to flow into the handler -> the handler's analysis is wrong; a `throw` statement disappears entirely, so the throwing call site is never analysed (FN); destructors are never run on the unwind path, so a double-free / leak-in-dtor is missed |
| exception unwinding as a CFG edge | **no** (node exists) | `TacInstruction.Invoke` / `LandingPad` / `Resume` and `TacCfg.EdgeKind.UNWIND` exist and `TacCfgBuilder` understands them, but none is ever constructed | the IR *could* express unwinding; the frontend does not use it |
| `new` / `delete` and ownership | approximated | `ExpressionTranslator.translateNew` -> `Alloc(target, typeName, ctorArgs)` with the type as a **string**; `translateDelete` -> `Free(target)` | `Free` carries no type, so `delete` on a `void*` or on a mismatched type is not detectable; `new T[N]` vs `new T` is distinguished only by a size embedded in the *type string* and on the `TacVar` type, not on the `Alloc` node; `delete[]` is not distinguished from `delete` |
| references | approximated | `TacType.Reference(referent)`, `sizeBytes()` hard-coded to 8 | a reference is indistinguishable from a pointer; the "cannot be reseated / cannot be null" invariants are not enforced or checkable |
| reference lifetime (dangling) | **no** | no lifetime node beyond `Alloca.staticLocal` | CWE-562-style dangling-reference detection is not possible from the IR |
| namespaces | approximated | `TacFunction.qualifiedName`; `DeclarationTranslator.translateNamespace` pushes/pops a namespace stack | a namespace is a name prefix only; `using namespace` / `using` declarations are `Comment`s -> an unqualified call that would resolve by ADL is attributed to whatever the parser picked |
| ADL | **no** | no scope-resolution model | — |
| `constexpr` / `consteval` | **no** | no qualifier beyond `const`; `DeclSpecTranslator` does not distinguish them | a `constexpr` function's result is treated as an unknown runtime value rather than a constant -> missed constant-folding opportunities and spurious "value may be uninitialized" reports |
| lambdas | **no** | `ExpressionTranslator.translateLambda` -> `TacConst("lambda#" + System.nanoTime())` | the capture list and the lambda body are **entirely dropped** -> taint flowing into or out of a lambda is invisible (FN); the generated name contains `System.nanoTime()`, so the IR is **not reproducible** across runs |
| pack expansion / fold expressions | approximated | `ExpressionTranslator.translatePackExpansion` -> a single value; `translateFold` -> a chain of `PLUS` | a fold over a parameter pack is summed regardless of the fold operator (`&&`, `||`, `,` are all `PLUS`) -> wrong value; a pack expansion keeps only the first element |
| structured bindings | approximated | `DeclarationTranslator.translateStructuredBinding` -> `currentVersion` + `initializers.apply` | a structured binding's tuple decomposition is not represented |
| pointer-to-member (`p->*m`) | **no** | `ExpressionTranslator.translateBinary` (the `op_pmarrow`/`op_pmdot` branch) -> a `Call` to the magic callee `"__pointer_to_member_load"`; `DeclaratorTranslator.wrapType` builds `MemberPointer(UNKNOWN, t)` | the owner type is unknown and the access is an opaque magic call -> member resolution through a pointer-to-member is impossible |
| `std::` library semantics | out of scope (boundary noted) | `std::string` / `std::vector` are opaque aggregates with no fields in `TacType.Struct` | taint inside a `std::string` is invisible; the analysis boundary is "everything the library does to the bytes is a black box" — this is a deliberate scope limit, not a defect, but it must be stated in any coverage claim |

---

## Gaps, ranked by impact

1. **Short-circuit `&&` / `||` is erased.**
   *Gap:* both operands are always evaluated; the right operand is not guarded.
   *Concrete analysis error:* `if (p != NULL && *p == 1)` — the dereference is reported even though the guard makes it safe (false positive), and a tainted sink in the right operand is reported even when the left operand is false (false positive). A checker that relies on the guard to suppress a finding suppresses nothing, so the whole guarded family is FP.
   *Smallest IR change:* none needed — lower a logical operator to `Branch` + `Phi` in `ExpressionTranslator.translateBinary`, reusing the exact shape `ExpressionTranslator.translateConditional` already uses. This is a translator-only change; `Branch`, `Goto` and `Phi` all already exist.

2. **`try` / `catch` / `throw` are lowered straight-line.**
   *Gap:* no unwind edge; the handler body is ordinary reachable code; a `throw` statement vanishes.
   *Concrete analysis error:* every finding inside a catch handler is a false positive (the handler is not reachable by falling into it, and the state reaching it is not the post-call state); the throwing call site is never analysed, so a tainted value that escapes via `throw` is missed; destructors are never run on the unwind path, so a use-after-free / leak inside a destructor is missed.
   *Smallest IR change:* none needed — emit `Invoke(call, normalLabel, unwindLabel)` for every call inside a `try` body, a `LandingPad` with one `CatchClause` per handler, and `Resume` at the end of a handler. `TacInstruction.Invoke`, `LandingPad`, `CatchClause`, `Resume` and `TacCfg.EdgeKind.UNWIND` all already exist and `TacCfgBuilder` already builds the edges.

3. **Loop-carried values are not in SSA.**
   *Gap:* `LoopPhi` is a no-op marker and `TacBuilderContext.seedBlockDefs` bails out on loop headers.
   *Concrete analysis error:* a value written in a loop body and read at the top of the next iteration is invisible — taint and constants do not survive the back edge, so a tainted value assigned inside a loop and consumed after it is reported as untainted (false negative), and a value that is only assigned inside a loop is read as uninitialised at the loop header (false positive).
   *Smallest IR change:* give `LoopPhi` real incoming operands taken from the back edge, and stop the early return in `TacBuilderContext.seedBlockDefs` for loop headers; place phis at loop headers only, which needs dominance-frontier computation at the loop back edges.

4. **Range-based `for` becomes an infinite loop.**
   *Gap:* `StatementTranslator.translateRangeFor` emits `Branch(TacConst(1L), body, exit)` and a step block that only emits a `Comment`.
   *Concrete analysis error:* the loop's exit block is unreachable, so every statement after the loop is on an unreachable path (false negatives for everything downstream); an infinite-loop checker fires on every range-for; the iterator is absent, so per-iteration state is not modelled and the loop body is analysed as if it ran once with no carried state.
   *Smallest IR change:* lower the range-for to an explicit iterator loop — calls to `begin()`/`end()`, a `Branch` on `it != end`, and a step that calls `++it`. No new IR node is required.

5. **C++ class data members have no definition site.**
   *Gap:* `DeclarationTranslator.translateClass` skips every non-`static` member declaration, so a field never appears in the IR.
   *Concrete analysis error:* taint written to `this->field` inside a constructor has no definition to attach to; the field identity is instead reverse-engineered from "the ctor's first field-like Assign" by `DeclarationTranslator.r450PostTranslateFunction`, which mis-attributes any class whose constructor's first statement is not a field assignment.
   *Smallest IR change:* emit the field write as a `MemberStore` on a synthetic `this` aggregate, and the field read as a `MemberLoad`. Both `TacInstruction.MemberLoad` and `MemberStore` already exist and are currently never constructed.

6. **No virtual dispatch.**
   *Gap:* the IR has no vtable, no virtual flag, and no overridable set.
   *Concrete analysis error:* a call through a base pointer resolves to one static target, so the overriding implementation is never analysed — every vulnerability inside a virtual method is a false negative, and taint cannot flow across a virtual call.
   *Smallest IR change:* record the overridable set in the IR — e.g. a `boolean virtualDispatch` plus a target list on `Call`, or a program-level vtable map analogous to `TacProgram.classToParent` — and let the call-graph consumer resolve the call to a set of targets.

7. **`continue` inside a `switch` inside a loop leaves the switch.**
   *Gap:* `StatementTranslator.translateSwitch` pushes `(exitLabel, exitLabel)` as the break/continue pair.
   *Concrete analysis error:* the rest of the loop body after the switch becomes unreachable in the CFG — false negatives for everything there, and an infinite-loop or unreachability checker reports a spurious path.
   *Smallest IR change:* push the *enclosing* continue label when lowering a switch; `TacBuilderContext.pushLoop` already takes both labels.

8. **`switch` case values collapse to `0` for non-literal cases.**
   *Gap:* `StatementTranslator.extractCaseValue` only accepts an integer literal.
   *Concrete analysis error:* `case 'a':`, `case SOME_CONST:` and `case 1:` all become value `0`, so the dispatch selects the wrong arm — the analysis follows a path the program cannot take (false positives) and misses the arm it does take (false negatives).
   *Smallest IR change:* evaluate the case expression to a constant the same way `DeclarationTranslator.extractIntegerLiteral` does for enumerators, or store the case expression as an operand in `TacInstruction.Case` instead of a `long`.

9. **Compound assignment to a non-identifier lvalue drops the old value.**
   *Gap:* `ExpressionTranslator.translateCompoundAssign` falls back to `translateAssign` for any lvalue that is not an `IASTIdExpression`.
   *Concrete analysis error:* `buf[i] += 3` becomes `buf[i] = 3` — the analyzer believes the buffer holds only `3`, so a taint that was already in `buf[i]` is reported as gone (false negative) and the buffer's value range is wrong (false positives in overflow checks).
   *Smallest IR change:* load the lvalue, apply the operator, and store back — `Load` + `BinaryOp` + `Store`, all of which exist.

10. **`sizeof` of a VLA or runtime-sized object is `0`.**
    *Gap:* `ExpressionTranslator.evaluateSizeof` returns `null` for a non-static size, and the caller substitutes `0L`.
    *Concrete analysis error:* `char buf[n]; memcpy(dst, buf, sizeof(buf))` yields size `0`; the OOB checker treats a non-positive size as "unknown" and skips the check, so a real heap/stack overflow is missed.
    *Smallest IR change:* emit a runtime expression for the size instead of a constant — a `BinaryOp`/`Cast` that multiplies the runtime extent by the element size — so the checker can reason about the relation.

11. **Pointer arithmetic carries no provenance or element size.**
    *Gap:* `GetElementPtr` has a bare index list and a `resultType` that the translator sets to `UNKNOWN`; `TacType.Pointer` has only a pointee.
    *Concrete analysis error:* `p + 1` and `p + 1000` are indistinguishable in magnitude, so an out-of-bounds pointer computation cannot be detected from the IR; the OOB checker has to re-derive the bound from the declaration rather than from the arithmetic that produced the pointer.
    *Smallest IR change:* record the element size (and the base object's bounds) on `GetElementPtr`'s result type, so the result is a typed pointer into a known-size object.

12. **Variadics are not represented.**
    *Gap:* `VAStart`/`VAArg`/`VAEnd`/`VariadicCall` are never constructed, and `DeclaratorTranslator.wrapType` builds `Function` types with `isVariadic = false`.
    *Concrete analysis error:* a `va_arg` wrapper hides the tainted value it receives — taint entering the wrapper's variadic parameter is lost (false negative); a format-string sink cannot tell the format argument from the data arguments (false positives or false negatives on the format-string family).
    *Smallest IR change:* the nodes exist — mark the function type variadic, emit `VariadicCall` for a call to a variadic function, and emit `VAStart`/`VAArg`/`VAEnd` for the corresponding declarations.

13. **`_Atomic` and `volatile` ordering are not modelled.**
    *Gap:* the four atomic instructions and `Fence` are never constructed; `TacType.Atomic` is never instantiated; `volatile` is a type qualifier only.
    *Concrete analysis error:* a concurrent-modification or relaxed-ordering checker has nothing to match, so a genuine data race is missed; `__atomic_*` builtins look like ordinary calls.
    *Smallest IR change:* the nodes exist — route reads/writes of an `_Atomic`-qualified lvalue to `AtomicLoad`/`AtomicStore`, and `__atomic_*` builtins to `AtomicRMW`/`AtomicCmpXchg`.

14. **Unions have no member identity.**
    *Gap:* `TacType.Union` stores member *types* without names, and `TypeMapper.fieldIndexOf` only handles `Struct`.
    *Concrete analysis error:* every union member access resolves to ordinal 0 — a write through one member is seen as a write to all of them, and a read of member A returns member B's value (false positives on uninitialized-read checks, wrong taint attribution).
    *Smallest IR change:* give `TacType.Union` a parallel member-name list, the way `TacType.Struct` has one.

15. **Designated initializers can write the wrong field.**
    *Gap:* `InitializerTranslator.applyDesignated` uses the designator's raw signature as the field name.
    *Concrete analysis error:* if the raw signature is not the bare identifier, the ordinal lookup fails and the write falls back to ordinal 0 — the designated initializer lands in an unrelated field (false positives and false negatives on every field-sensitive check).
    *Smallest IR change:* strip the designator punctuation and use the bare member name, and handle the array-designator form (`[3]`) as an index rather than a field name.

16. **Lambdas are erased and non-reproducible.**
    *Gap:* `ExpressionTranslator.translateLambda` returns `TacConst("lambda#" + System.nanoTime())` and drops the body and capture list.
    *Concrete analysis error:* taint flowing into or out of a lambda is invisible (false negatives); the same source compiled twice yields different IR text, so any golden-file or cache-based comparison is unstable.
    *Smallest IR change:* lower the lambda body as a nested function (as the method's own comment already proposes) and give it a deterministic name derived from the enclosing function and a per-function counter.

17. **`this` is a string, not an object.**
    *Gap:* `ExpressionTranslator.translateLiteral` maps `lk_this` to `TacConst("this")`.
    *Concrete analysis error:* a member function's receiver is not an object, so `this->field` cannot be tied to the instance and the field's identity across the ctor/dtor pair has to be reconstructed by name matching.
    *Smallest IR change:* make `this` a `TacVar` of the class's pointer type, bound to the implicit object parameter in the member function's entry block.

18. **Bitfields, `restrict`, `setjmp`/`longjmp`, compound literals, and `throw` have no representation.**
    *Gap:* no nodes at all (bitfield widths, `restrict` is dropped by `TypeMapper.map`, `setjmp`/`longjmp` are ordinary calls, compound literals and `throw` hit the "unhandled" path and are replaced by the constant `0`).
    *Concrete analysis error:* bitfield reads/writes operate on the whole field (wrong values and wrong taint granularity); `restrict` aliasing is assumed (false positives on alias-based checks); `longjmp` is modelled as returning to its call site (wrong reachability after the jump); a compound literal's contents are erased and a `throw` disappears, so a tainted value that escapes via either is missed.
    *Smallest IR change:* bitfields need a width on the field and a mask/extract pair; `restrict` needs `TypeMapper.map` to pass the qualifier through; `setjmp`/`longjmp` need a dedicated node (or a call-site marker) so the CFG can model the non-local jump.

19. **The CFG has two disagreeing notions of the graph.**
    *Gap:* `TacCfgBuilder` derives edges from the instruction stream, while `TacBuilderContext.emit` / `wireEdge` maintain `TacBasicBlock`'s successor and predecessor lists incrementally; `seedBlockDefs` uses the incremental lists to place phis.
    *Concrete analysis error:* a phi can be placed against predecessors that the authoritative `TacCfg` does not have (or vice versa), so a merge value can be wrong — a spurious "uninitialized at the merge" or a lost value.
    *Smallest IR change:* make `TacCfg` the single source of truth and have the phi-insertion pass query it, or derive both from the same pass.

20. **Documentation overstates coverage.**
    *Gap:* `fathom-tac/docs/COVERAGE.md` claims `_Atomic T` lowers to `TacType.Atomic` plus `AtomicLoad`/`AtomicStore` instructions, and lists `volatile` storage as "volatile load/store"; the code shows those records are never constructed and `TacType.Atomic` is never instantiated.
    *Concrete analysis error:* an analyst who trusts the coverage table will believe atomic and volatile accesses are modelled and will not look for the missing handling — a silent blind spot rather than a wrong answer.
    *Smallest IR change:* none in the IR; update the coverage table to distinguish "the IR has a node" from "the frontend emits it", and add a regression test that asserts each claimed opcode actually appears in a built program.

---

## Unknowns / risks

* The Clang-based frontend in `fathom-clang` (`ClangTranslator`) targets the same IR and was **not** audited
  here; it was only observed to emit a similar instruction mix. Any per-construct verdict that depends on
  the lowering path (short-circuit, range-for, `try`/`catch`) must be re-checked there before being stated
  about the IR as a whole.
* `fathom-dfa` consumes the IR; this audit judged the IR, not the checkers. Where a consequence is described
  ("the checker sees X"), that is the direct consequence of the IR's content, not a measurement of the
  checker's actual behaviour.
* `TacType.Struct`'s reported size is the plain sum of member sizes, so it disagrees with the real ABI
  layout for any struct with padding. Whether that matters depends on which checks consume `sizeBytes()`
  directly — that was not traced here.
* `ExpressionTranslator.translateAssign` re-versions the base variable on a field write ("R607"). The
  interaction between that and `TacBuilderContext.seedBlockDefs`'s phi placement was not exhaustively
  traced; it is a plausible source of additional merge-value errors beyond item 19.
* The `fathom-tac/docs/AST-TO-IR.md` and `IR-DESIGN.md` files were not line-by-line reconciled against the
  code, except for the specific `COVERAGE.md` claims quoted above, which were checked and found
  overstated.

## Suggested next step

Take gap 1 (short-circuit `&&`/`||`) first: it is a translator-only change in
`ExpressionTranslator.translateBinary`, it reuses `Branch`/`Goto`/`Phi` exactly as
`ExpressionTranslator.translateConditional` already does, and it is the highest-impact item on this list
because it produces false positives on an extremely common C idiom. Follow with gap 2
(`try`/`catch` -> `Invoke`/`LandingPad`/`Resume`), for which the IR nodes already exist and only need to be
emitted.