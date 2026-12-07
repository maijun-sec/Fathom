# TAC IR Design Document

> Three-Address-Code intermediate representation for Eclipse CDT C/C++.
> Modelled after LLVM IR / MLIR but tailored for static-analysis data-flow passes
> (reaching-def, live-vars, available-exprs, const-prop).

## 1. Goals & non-goals

| Goal | How the design serves it |
|------|--------------------------|
| **SSA-form IR** | Every `TacVar` has a monotonically-increasing version per source name. |
| **Faithful lowering of every C/C++ construct that CDT parses** | One sealed `TacInstruction` record (or small idiom) per AST node kind. |
| **First-class type system** | `TacType` sealed interface (13 records). Every operand carries its type. |
| **Basic blocks + explicit CFG** | `TacBasicBlock` with predecessor/successor labels. `Branch` / `Goto` / `Return` / `Switch` terminators. |
| **Exception edges** | `Invoke` + `LandingPad` + `Resume` + per-block `exceptionSuccessors`. |
| **Atomics, variadic, C++ classes** | Dedicated instruction records; emitted by their translators. |
| **Human-readable text format** | ANTLR4 grammar (`Tac.g4`) covers every record; round-trip supported. |
| **Immutable after build** | Construct once via `TacBuilder`; consumers see unmodifiable views. |

Non-goals: optimisations (constant-folding, GVN, etc.), pointer-alias analysis,
virtual-dispatch resolution. Downstream passes may add those.

## 2. IR shape (sealed interface hierarchy)

```
TacProgram
 ├── globals    : List<GlobalVariable>
 ├── functions  : LinkedHashMap<String, TacFunction>
 └── preprocessorNotes : List<String>

TacFunction
 ├── name       : String
 ├── returnType : TacType
 ├── parameters : List<TacVar>
 ├── blocks     : LinkedHashMap<String, TacBasicBlock>   // entry = "entry"
 └── exceptionSuccessors : List<String>                 // B-C4: optional unwind edges

TacBasicBlock
 ├── label       : String                            // unique within function
 ├── instructions: List<TacInstruction>              // immutable view
 ├── successors   : List<String>                      // normal CFG edges
 └── predecessors : List<String>
```

### 2.1 Operands

```
TacOperand (sealed)
 ├── TacVar(String name, int version, TacType type)     // SSA version
 └── TacConst(Object value, TacType type)               // literal / sentinel
       value can be Long / Double / Boolean / Character / String / NULL
```

* `TacVar` is the only thing on the LHS of any assignment.
* `TacConst.NULL` is the sentinel for `nullptr` / `NULL`.
* `Double.NaN` compares equal to itself (for analysis stability).

### 2.2 Instruction set (sealed `TacInstruction`)

| Family     | Instruction      | Meaning                                          |
|------------|------------------|--------------------------------------------------|
| Data       | `Assign`         | `target = source`                                |
|            | `BinaryOp`       | `target = left <op> right`                       |
|            | `UnaryOp`        | `target = <op> operand`                          |
|            | `Cast`           | `target = (TacType) source`                      |
| Memory     | `Alloca`         | `target = alloca type, name, alignment`          |
|            | `Load`           | `target = *address`                              |
|            | `Store`          | `*address = value`                               |
|            | `GetElementPtr`  | `target = gep base, indices…, resultType`        |
|            | `ExtractValue`   | `target = aggregate[indices…]`                   |
|            | `InsertValue`    | `target = aggregate[indices…] = value`           |
|            | `MemberLoad`     | legacy: `target = base.field` (use GEP+Load)    |
|            | `MemberStore`    | legacy: `base.field = value` (use GEP+Store)    |
|            | `ArrayLoad`      | legacy: `target = base[index]`                   |
|            | `ArrayStore`     | legacy: `base[index] = value`                    |
| Calls      | `Call`           | `target = f(args…)`                              |
|            | `Invoke`         | `target = invoke f(args…) normal→L unwind→L`     |
|            | `Alloc`          | heap `target = new T(args…)`                     |
|            | `Free`           | `delete operand`                                 |
| Variadic   | `VAStart`        | `va_start vaList`                                |
|            | `VAArg`          | `target = va_arg vaList, requestedType`          |
|            | `VAEnd`          | `va_end vaList`                                   |
|            | `VariadicCall`   | call with separate fixed / var args                |
| Atomics    | `Fence`          | `fence order`                                     |
|            | `AtomicLoad`     | `target = load atomic order valueType, address`   |
|            | `AtomicStore`    | `store atomic order value, address`               |
|            | `AtomicRMW`      | `target = atomicrmw order op address, value`      |
|            | `AtomicCmpXchg`  | `target = cmpxchg success/failure expected, desired` |
| Control    | `Label`          | block-header marker                                |
|            | `Goto`           | unconditional jump                                |
|            | `Branch`         | `if cond goto L_true else L_false`                |
|            | `Return`         | `ret value?`                                      |
|            | `Switch`         | LLVM-style `switch cond { v→L; …; default→L }`   |
|            | `LandingPad`     | `landingpad target clauses…`                      |
|            | `Resume`         | `resume` (rethrow)                                 |
| SSA        | `Phi`            | `target = phi(src1@L1, src2@L2, …)`               |
| Misc       | `Nop`            | placeholder                                       |
|            | `Comment`        | `// text` — ignored by analysis                    |

`Call.target` and `Invoke.target` may be `null` for void calls.

## 3. Type system

`TacType` is a sealed interface with 13 records modelled after LLVM's `Type`:

| Record | Example | Notes |
|--------|---------|-------|
| `Void`              | `void`             | canonical bottom for return type |
| `Primitive(kind, sizeBytes)` | `int`, `char`, `bool` | `PrimitiveKind` enum has BOOL, CHAR, SCHAR, UCHAR, SHORT, USHORT, INT, UINT, LONG, ULONG, LONGLONG, ULONGLONG, INT128, FLOAT, DOUBLE, LONGDOUBLE, FLOAT128, WCHAR, CHAR16, CHAR32, HALF, BFLOAT16 |
| `Pointer(pointee, addrSpace)` | `int*`     | `addrSpace` defaults to 0 |
| `Reference(referent)`         | `int&`     | C++ lvalue ref (size = pointer size) |
| `Array(element, length)`       | `int[10]`   | length ≥ 0 |
| `Struct(name, fields, fieldNames, sizeBytes)` | `struct S` | `fields.size() == fieldNames.size()` |
| `Union(name, alternatives, sizeBytes)`  | `union U`   | size = max(member) |
| `Function(returnType, paramTypes, isVariadic, isNoexcept)` | `int (*)(int)` | |
| `Vector(element, lanes)`        | `<4 x float>` | SIMD |
| `Complex(component)`             | `_Complex float` | size = 2 * component |
| `Atomic(base)`                   | `_Atomic int`   | wrapped atomic |
| `Qualified(qualifiers, inner)`  | `const int` | `Qualifier` ∈ {CONST, VOLATILE, RESTRICT} |
| `MemberPointer(classType, memberType)` | `int S::*` | size = 16 (ptr+offset) |

`TacType.UNKNOWN` is the placeholder used when `TypeMapper` cannot resolve.

## 4. SSA construction

* Each `TacFunction` carries a fresh version map seeded with parameters at version 0.
* `currentVersion(name, type)` returns the latest version; allocates version 0 if unseen.
* `freshVersion(name, type)` allocates the next version and tracks the binding in the
  current scope so `exitScope()` rolls back.
* `Phi` instructions are inserted at merge blocks via `TacBuilderContext.recordPhiSource()`.
* `Mem2Reg` pass runs after each function: trivial `alloca+load+store` patterns
  are promoted to SSA values (stack slot is dropped).

## 5. Control flow

* Every block ends with a terminator: `Goto`, `Branch`, `Return`, `Switch`,
  `LandingPad`+`Resume`, or fall-through.
* `Switch(condition, defaultLabel, cases)` is an LLVM-style jump table.
  `Case(long value, String label)` carries each arm.
* `try` / `catch` lowers as `Invoke` inside the try, `LandingPad` at each catch
  arm, `Resume` for catch-all rethrow. Exception edges go in
  `TacFunction.exceptionSuccessors` and `TacBasicBlock` predecessors.

## 6. Memory model

* `Alloca(TacVar target, TacType allocatedType, String name, int alignment)`
  reserves stack storage; result is a pointer-typed SSA value.
* `Load` / `Store` operate on pointer-typed addresses.
* `GetElementPtr(base, indices, resultType)` computes an interior pointer.
* `ExtractValue(aggregate, indices)` / `InsertValue(aggregate, value, indices)`
  operate on aggregates (struct/array).
* `Mem2Reg` is a tiny mem2reg-like pass: `Alloca` whose only uses are
  load/store/getelementptr in the same function is promoted to direct SSA.

## 7. Globals & linkage

`TacProgram.GlobalVariable(name, type, initializer, linkage, isConst, isVolatile)`
where `Linkage ∈ {EXTERNAL, INTERNAL, WEAK, LINKONCE_ODR, COMMON, THREAD_LOCAL}`.

## 8. Atomics

Memory-order enum: `RELAXED, CONSUME, ACQUIRE, RELEASE, ACQ_REL, SEQ_CST`.
RMW ops: `ADD, SUB, AND, OR, XOR, NAND, MIN, MAX, UMIN, UMAX, XCHG`.

## 9. C++ class model

* `TacType.Struct` represents a C++ class with no inheritance / no vtable.
* Virtual dispatch: `VirtualCall(target, object, vtableIndex, args)` lowers to
  load-vptr → load-fn → call. (Out of scope for v1; surface as comment.)
* Constructors / destructors: `CtorCall(result, classType, args)` /
  `DtorCall(object, classType)`. Itanium name mangling for the symbol.

## 10. Concurrency model

Threads / thread-locals not represented as IR constructs beyond the
`THREAD_LOCAL` linkage kind. Atomic ops (see §8) provide the actual
synchronisation primitives.

## 11. Text format

The `.tac` format is a stable, human-readable text representation of the IR
defined by `Tac.g4` (ANTLR4 grammar). One program per file. `TacTextWriter`
emits, `TacTextCodec` parses. Round-trip equivalence is verified by
`TacTextRoundTripTest`.

## 12. Public API

```java
TacProgram prog = new TacBuilder()
    .withTarget(TargetConfig.X86_64_LINUX)
    .build(translationUnit);

TacFunction foo = prog.function("foo");
for (TacBasicBlock block : foo.blocks()) {
    for (TacInstruction ins : block.instructions()) {
        // analyse …
    }
}

String pretty = new TacPrinter().format(prog);
prog.toTacFile(Path.of("out.tac"));                  // write text
TacProgram back = TacTextCodec.read(Path.of("out.tac")); // parse text
```

## 13. Invariants

* `TacVar.name` is non-empty; `TacVar.version ≥ 0`.
* `TacBasicBlock` ends with at most one terminator.
* `TacFunction` has exactly one block labelled `"entry"`.
* `Load`/`Store` addresses are pointer-typed.
* `Phi` has at least one `(predecessorLabel, source)` pair.
* `TAC` program is immutable after `TacBuilder.build()` returns.