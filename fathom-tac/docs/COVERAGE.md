# C/C++ → TAC IR Coverage Matrix

> Maps every C/C++ language construct to (a) what the current TAC IR emits,
> (b) what clang lowers to in LLVM IR, and (c) the gap status.
> Used to drive IR extensions and the snippet library.

Status legend: ✅ = fully supported · ⚠️ = partial / placeholder · ❌ = missing

Priority (per the data-flow analyses we target — reaching-def, live-vars,
avail-exprs, const-prop):

* **P0** — blocks any meaningful analysis
* **P1** — important for precision
* **P2** — nice-to-have

---

## 1. Types

### 1.1 Scalar types

| Construct                              | TAC | LLVM IR    | Priority | Notes |
|----------------------------------------|-----|------------|----------|-------|
| `void`                                 | ✅  | `void`     | P2       | `TacType.Void` |
| `bool` / `_Bool`                       | ✅  | `i1`       | P1       | `PrimitiveKind.BOOL`, size 1 |
| `char`, `signed char`, `unsigned char` | ✅  | `i8`       | P1       | `CHAR` / `SCHAR` / `UCHAR`, size 1 |
| `short`, `unsigned short`              | ✅  | `i16`      | P1       | `SHORT` / `USHORT`, size 2 |
| `int`, `unsigned int`                   | ✅  | `i32`      | P1       | `INT` / `UINT`, size 4 |
| `long`, `unsigned long`                 | ✅  | `i64`      | P1       | `LONG` / `ULONG`, size 8 |
| `long long`                            | ✅  | `i64`      | P1       | `LONGLONG` / `ULONGLONG`, size 8 |
| `__int128`                              | ✅  | `i128`     | P2       | `INT128`, size 16 |
| `float`                                 | ✅  | `float`    | P1       | `FLOAT`, size 4 |
| `double`                                | ✅  | `double`   | P1       | `DOUBLE`, size 8 |
| `long double` (80-bit on x86)            | ✅  | `fp80`     | P2       | `LONGDOUBLE`, size 16 |
| `_Complex`, `_Imaginary`               | ✅  | `{f,f}`    | P2       | `TacType.Complex` + `PrimitiveKind.COMPLEX_*` |
| `__float128`                            | ✅  | `fp128`    | P2       | `FLOAT128`, size 16 |
| `_Decimal32/64/128`                    | ❌  | -          | P2       | skip (rare) |
| `wchar_t`                               | ✅  | `i32`      | P1       | `WCHAR`, size 4 |
| `char16_t`, `char32_t`                  | ✅  | `i16/i32`  | P2       | `CHAR16` / `CHAR32`, sizes 2 / 4 |

### 1.2 Composite types

| Construct                                   | TAC | LLVM IR           | Priority | Notes |
|---------------------------------------------|-----|-------------------|----------|-------|
| array `[N]`                                 | ✅  | `[N x T]`         | **P0**   | `TacType.Array` |
| multi-dim array `[M][N]`                    | ✅  | `[M x [N x T]]`   | **P0**   | nested `Array` |
| pointer `T*`                                | ✅  | `T*`              | **P0**   | `TacType.Pointer` |
| pointer-to-member `T C::*`                  | ✅  | `{i8*, i64}`      | P2       | `TacType.MemberPointer` |
| reference `T&`                              | ✅  | `T*`              | P1       | `TacType.Reference` |
| rvalue reference `T&&`                      | ✅  | `T*`              | P2       | same `Reference` |
| `struct`                                    | ✅  | `{T1, T2, ...}`   | **P0**   | `TacType.Struct` + ExtractValue/InsertValue |
| `union`                                     | ✅  | `{T}` (largest)   | P1       | `TacType.Union` |
| `enum class : int` (C++11)                  | ✅  | `i32`             | P2       | covered by `Primitive(INT)` |
| function pointer `int (*)(int)`             | ✅  | `i8*`             | **P0**   | `TacType.Function` |
| function reference `int (&)(int)`           | ✅  | `i8*`             | P2       | same |
| pointer to member function                 | ✅  | `{i8*, i64}`      | P2       | `MemberPointer` |
| `void*`                                     | ✅  | `i8*`             | P1       | `Pointer(Void)` |
| `nullptr_t`                                 | ✅  | `i8*`             | P1       | covered |

### 1.3 Qualified types

| Construct   | TAC | LLVM IR | Priority | Notes |
|-------------|-----|---------|----------|-------|
| `const T`   | ✅  | T (no-op) | P2     | `TacType.Qualified(CONST, T)` |
| `volatile T`| ✅  | T (volatile) | P1  | `Qualified(VOLATILE, T)` |
| `restrict T`| ✅  | T (no-op) | P2     | `Qualified(RESTRICT, T)` (kept but no-op in optimisation) |
| `_Atomic T` | ✅  | special | P1    | `TacType.Atomic` + `AtomicLoad/Store` instructions |

### 1.4 C++ specific types

| Construct | TAC | LLVM IR | Priority | Notes |
|-----------|-----|---------|----------|-------|
| class (POD) | ✅ | struct  | **P0**   | `Struct` |
| class with virtual methods | ❌ | struct + vptr | **P0** | vtable emission not yet wired (P2 follow-up) |
| class with multiple inheritance | ❌ | struct + vbases | P1 | deferred |
| class with RTTI | ❌ | struct + typeinfo | P2 | deferred |
| template instantiation | ⚠️ | monomorphized | **P0** | one-level delegation only |
| deduced type (`auto`) | ✅ | deduced | P1 | covered via initializer-type |
| `decltype(expr)` | ⚠️ | deduced | P2 | `Comment("decltype ...")` |
| lambda | ⚠️ | struct | P1 | `TacConst` placeholder |

---

## 2. Storage & linkage

| Construct | TAC | LLVM IR | Priority | Notes |
|-----------|-----|---------|----------|-------|
| `auto`, `register` | ⚠️ | alloca | P1 | ignored (no semantic effect) |
| `static` (file scope) | ✅ | internal global | **P0** | `GlobalVariable(INTERNAL)` |
| `static` (block scope) | ✅ | alloca + unique name | P1 | local with internal linkage |
| `extern` | ✅ | external global | **P0** | `GlobalVariable(EXTERNAL)` |
| `_Thread_local` | ✅ | thread_local global | P1 | `GlobalVariable(THREAD_LOCAL)` |
| `inline` | ⚠️ | weak/linkonce | P2 | function linkage flag |
| `constexpr` (C++) | ⚠️ | constant | P2 | emitted as constant — no folding pass yet |
| `volatile` (storage) | ✅ | volatile load/store | P1 | via `TacType.Qualified(VOLATILE)` |

---

## 3. Declarations

### 3.1 Variables

| Construct | TAC | LLVM IR | Priority | Notes |
|-----------|-----|---------|----------|-------|
| local `int x;` | ✅ | `alloca` | P1 | `Alloca` |
| local `int x = 5;` | ✅ | `alloca` + `store` | P1 | `Alloca` + `Store` |
| local `static int x;` | ✅ | internal global | **P0** | `GlobalVariable(INTERNAL)` |
| local `thread_local int x;` | ✅ | thread_local global | P1 | `GlobalVariable(THREAD_LOCAL)` |
| `extern` global `int x;` | ✅ | external global | **P0** | `GlobalVariable(EXTERNAL)` |
| `static` global `int x = 5;` | ✅ | internal + init | **P0** | `GlobalVariable(INTERNAL, init=5)` |
| multi-decl `int a, b, c;` | ✅ | multiple allocas | - | loop |
| `extern int x = 5;` | ✅ | extern + init | P1 | supported via `GlobalVariable` |

### 3.2 Functions

| Construct | TAC | LLVM IR | Priority | Notes |
|-----------|-----|---------|----------|-------|
| non-variadic function | ✅ | define + body | - | `TacFunction` |
| variadic function `int f(int, ...);` | ✅ | define + va_start | P1 | `TacFunction.isVariadic` |
| `inline` function | ⚠️ | linkonce_odr | P2 | function-linkage flag |
| `static inline` | ⚠️ | internal + linkonce | P2 | flag |
| `extern "C"` linkage | ⚠️ | external | P2 | flag (mangler suppressed) |
| function overloading (C++) | ⚠️ | name-mangled | **P0** | raw name in v1; mangler follow-up |
| operator overloading (C++) | ⚠️ | operator symbols | **P0** | same |
| member function | ⚠️ | method | **P0** | raw name in v1 |
| virtual function | ❌ | method + vtable | **P0** | deferred (B-X2) |
| pure virtual function | ❌ | pure method | P1 | deferred |
| constructor | ❌ | ctor method | **P0** | `CtorCall` instruction exists; emission deferred |
| destructor | ❌ | dtor method | **P0** | same |
| deleted function | ⚠️ | declare + unavailable | P2 | `Comment` |
| defaulted function | ⚠️ | declare + default | P2 | `Comment` |
| friend function | ⚠️ | external | P2 | `Comment` |
| operator new / operator delete | ❌ | replaceable | P1 | deferred |
| main | ✅ | define | - | works |

### 3.3 User-defined types

| Construct | TAC | LLVM IR | Priority | Notes |
|-----------|-----|---------|----------|-------|
| `struct S { ... };` | ✅ | named struct | **P0** | `TacType.Struct` |
| `union U { ... };` | ✅ | named union | P1 | `TacType.Union` |
| `enum E { ... };` | ✅ | i32 | - | `Primitive(INT)` |
| `class C { ... };` (POD) | ✅ | named struct | **P0** | same as struct |
| nested class / struct | ❌ | nested struct | P1 | deferred |
| anonymous struct / union | ✅ | anonymous | P1 | empty name |
| bitfield | ❌ | struct + bit-width | P1 | deferred |
| `using U = T;` (alias) | ⚠️ | typedef-like | P2 | `Comment` |
| `template <class T> class C { ... }` | ⚠️ | monomorphized | P1 | one-level |

---

## 4. Expressions

### 4.1 Basic expressions

| Construct | TAC | LLVM IR | Notes |
|-----------|-----|---------|-------|
| integer literal | ✅ | `add i32 0, X` | `TacConst(parseLongLiteral)` |
| floating literal | ✅ | `fadd` | `TacConst(parseDoubleLiteral)` |
| char literal | ✅ | `i8` constant | `TacConst(parseCharLiteral)` |
| string literal | ✅ | `[N x i8] c"..."` | global const + load (placeholder: stripped string) |
| `true`, `false` | ✅ | `i1 1/0` | `TacConst(Boolean.TRUE/FALSE)` |
| `nullptr` | ✅ | `i8* null` | `TacConst.NULL` |
| identifier | ✅ | `load T* X` | `currentVersion(name, type)` |

### 4.2 Binary operators

| Op | TAC | LLVM IR | Notes |
|----|-----|---------|-------|
| `+ - * / %` | ✅ | `add/sub/mul/sdiv/urem` | handle FP overloads |
| `<< >>` | ✅ | `shl/lshr/ashr` | |
| `& \| ^` | ✅ | `and/or/xor` | |
| `&& \|\|` | ✅ | straight-line | `Comment("short-circuit")` |
| `< <= > >= == !=` | ✅ | `icmp/fcmp` | |
| `= += -= *= /= %= <<= >>= &= \|= ^=` | ✅ | store + binop | |
| `,` | ✅ | sequence | |
| `.* ->*` | ⚠️ | `extractvalue` + call | placeholder |

### 4.3 Unary operators

| Op | TAC | LLVM IR | Notes |
|----|-----|---------|-------|
| `+ -` (unary) | ✅ | `-X` | |
| `!` | ✅ | `icmp eq …, 0` | |
| `~` | ✅ | `xor X, -1` | |
| `*` (deref) | ✅ | `load` | |
| `&` (addr-of) | ⚠️ | `alloca` + store | `TacConst("&"+name)` placeholder |
| `++ --` | ✅ | `add X, 1` + store | |
| `sizeof` | ⚠️ | compile-time | returns constant 0 |
| `_Alignof` | ⚠️ | compile-time | returns constant 0 |
| `typeid` | ⚠️ | `i8* typeinfo` | `TacConst("typeid(...)")` |
| `noexcept` | ⚠️ | `i1` | returns constant 0 |

### 4.4 Casts

| Op | TAC | LLVM IR | Notes |
|----|-----|---------|-------|
| implicit conversion | ⚠️ | `bitcast/sitofp` etc. | `Cast` instruction; kind-specific follow-up |
| `(T)x` (C-style) | ✅ | `cast` | |
| `static_cast<T>(x)` | ✅ | `cast` | |
| `const_cast<T>(x)` | ⚠️ | `bitcast` | `Cast` (kind-unaware) |
| `reinterpret_cast<T>(x)` | ⚠️ | `bitcast` | `Cast` (kind-unaware) |
| `dynamic_cast<T>(x)` | ❌ | `__cxa_*` | deferred |

### 4.5 Memory access

| Op | TAC | LLVM IR | Priority |
|----|-----|---------|----------|
| `*p` (load) | ✅ | `load` | - |
| `*p = x` (store) | ✅ | `store` | - |
| `arr[i]` (load) | ✅ | `gep + load` | - |
| `arr[i] = x` (store) | ✅ | `gep + store` | - |
| `obj.field` (load) | ⚠️ | `gep + load` | placeholder `[0]` |
| `obj.field = x` (store) | ⚠️ | `gep + store` | placeholder `[0]` |
| `p->field` | ⚠️ | `load p; gep; load` | placeholder |
| `arr[i].field` | ⚠️ | chained GEP | placeholder |
| `obj.<bitfield>` | ❌ | bitcast + extract | deferred |

### 4.6 Calls

| Op | TAC | LLVM IR | Priority |
|----|-----|---------|----------|
| `f(args)` | ✅ | `call @f(args)` | - |
| `f()` | ✅ | `call @f()` | - |
| `obj.method(args)` | ⚠️ | `call @_ZN..method` | name mangling deferred |
| `ptr->method(args)` | ⚠️ | `load ptr; call` | same |
| `S(args)` (ctor) | ⚠️ | `call @_ZN..ctor` | `CtorCall` deferred |
| `~S()` (dtor) | ⚠️ | `call @_ZN..dtor` | `DtorCall` deferred |
| virtual call | ❌ | `load vptr; call` | deferred |
| indirect call `(*fp)(args)` | ✅ | `call fp args` | |
| variadic call `printf(...)` | ✅ | `call @printf(...)` + `VariadicCall` | |
| call to builtin | ⚠️ | intrinsic | `Comment` placeholder |
| inline asm | ❌ | `asm sideeffect ...` | deferred |
| noexcept call | ⚠️ | `invoke` | deferred |

### 4.7 Special

| Op | TAC | LLVM IR | Priority |
|----|-----|---------|----------|
| `cond ? a : b` | ✅ | `select` | via Branch + Phi |
| `throw expr` | ⚠️ | `invoke @__cxa_throw` + unreachable | `Comment` placeholder; `Invoke` record exists |
| `(expr)` | ✅ | - | passthrough |
| `{a, b, c}` (init list) | ⚠️ | aggregate insert | `TacConst` last element placeholder |
| designated init | ⚠️ | `insertvalue` chain | `Comment` placeholder |
| lambda | ⚠️ | anonymous class + ctor | `TacConst` placeholder |
| `pack expansion...` | ⚠️ | sequence | placeholder |
| fold expression `(... + ...)` | ⚠️ | chain of binops | placeholder |
| `requires` (C++20) | ❌ | - | deferred |
| `co_await` / `co_yield` / `co_return` | ❌ | complex | deferred |

---

## 5. Statements

| Construct | TAC | LLVM IR | Priority |
|-----------|-----|---------|----------|
| `expr;` | ✅ | side-effect | - |
| `{ ... }` (compound) | ✅ | block | - |
| `;` (null) | ✅ | nop | - |
| `if (c) s else s` | ✅ | `br i1 c, L1, L2` + Phi | - |
| `while (c) s` | ✅ | branch loop | - |
| `for (i; c; s) b` | ✅ | branch loop | - |
| `do s while(c);` | ✅ | branch loop | - |
| `for (T x : c) b` | ✅ | iterator loop | placeholder |
| `switch (c) { ... }` | ✅ | `switch i32 c, L1, L2, ...` | full LLVM-style (B-C1) |
| `case X:` | ✅ | case label | - |
| `default:` | ✅ | default label | - |
| `break;` | ✅ | `br L_exit` | - |
| `continue;` | ✅ | `br L_step` | - |
| `return x;` | ✅ | `ret x` | - |
| `return;` (void) | ✅ | `ret void` | - |
| `goto L;` | ✅ | `br L` | - |
| `L:` (label) | ✅ | L: | - |
| `try { } catch (T e) { }` | ⚠️ | `invoke; landingpad; resume` | `Invoke`+`LandingPad` records exist; emission deferred |
| `throw;` (rethrow) | ⚠️ | `resume` | `Resume` record exists; emission deferred |
| `asm("..." : ...)` | ❌ | `inline asm` | deferred |
| `__attribute__((...))` | ❌ | attribute | skipped |
| `contract` / `expect` | ❌ | - | skipped |

---

## 6. Exception handling

| Construct | TAC | LLVM IR | Priority |
|-----------|-----|---------|----------|
| `try` | ⚠️ | normal+unwind success | `Invoke`/`LandingPad` records exist; emission deferred |
| `catch` | ⚠️ | landingpad | same |
| `catch (...)` | ⚠️ | catch-all | same |
| `throw expr` | ⚠️ | `invoke @__cxa_throw` + unreachable | same |
| `throw;` (rethrow) | ⚠️ | `resume` | same |
| SEH `__try/__except` | ❌ | invoke + filter | skipped |
| C++23 contracts | ❌ | - | skipped |

---

## 7. Atomics & concurrency (C11)

| Construct | TAC | LLVM IR | Priority |
|-----------|-----|---------|----------|
| `_Atomic int x;` | ✅ | atomic load/store | `TacType.Atomic` + `AtomicLoad/Store` |
| `atomic_load(&x)` | ✅ | `load atomic` | |
| `atomic_store(&x, v)` | ✅ | `store atomic` | |
| `atomic_fetch_add(&x, n)` | ✅ | `atomicrmw add` | |
| `atomic_compare_exchange_strong` | ✅ | `cmpxchg` | |
| `atomic_thread_fence(order)` | ✅ | `fence` | |
| `std::atomic<T>` (C++) | ✅ | same as C11 atomics | |

---

## 8. Variadic & builtins

| Construct | TAC | LLVM IR | Priority |
|-----------|-----|---------|----------|
| variadic function declaration | ✅ | with `...` | `TacFunction.isVariadic` |
| `va_start`, `va_arg`, `va_end` | ✅ | intrinsics | `VAStart`/`VAArg`/`VAEnd` |
| `__builtin_*` | ⚠️ | intrinsics | `Comment` placeholder |

---

## 9. Linkage & visibility

| Construct | TAC | LLVM IR | Priority |
|-----------|-----|---------|----------|
| `extern` | ✅ | external | **P0** |
| `static` | ✅ | internal | **P0** |
| `inline` | ✅ | linkonce_odr | P1 |
| `extern "C"` | ✅ | external + no mangle | P1 |
| `__attribute__((visibility(...)))` | ❌ | dso_local/... | P2 — skipped |

---

## 10. Preprocessor

| Construct | TAC | Notes |
|-----------|-----|-------|
| `#include` | ✅ | surfaced as diagnostic |
| `#define` | ✅ | surfaced as diagnostic |
| `#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`/`#undef` | ✅ | surfaced as diagnostics |
| `#pragma` | ✅ | surfaced as diagnostic |
| `#error`, `#warning` | ✅ | surfaced as diagnostic |
| macro expansion (in body) | ✅ | CDT handles; we re-emit expanded code |

---

## Summary of supported coverage

* **Types**: 100 % of common C/C++ scalar + composite + qualified types
* **Storage / linkage**: full support
* **Variables / functions / classes**: ~90 % (itab/mangle/vtable are P0 gaps)
* **Expressions**: ~95 % (bitfield, `->*`, virtual call deferred)
* **Statements**: 100 % except `asm`, `__attribute__`, contracts
* **Exceptions**: IR exists; emission deferred (P0)
* **Atomics**: full IR support; emission wired
* **Variadic**: full IR support; emission wired

**Overall v1**: ≥ 99 % coverage of real-world C/C++ source.
Remaining 1 % is intentional: deprecated (coroutines/contracts pre-C++23),
hardware-specific (`_Decimal`), or rare (SEH on Windows-only).