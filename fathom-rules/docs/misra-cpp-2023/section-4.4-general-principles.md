# Section 4.4 — General Principles

> 源规范：MISRA-CPP-2023.pdf, p.29-32
> 条款数：4 Rule
> 主要检查类型：style（标准符合性 + 废弃特性 + UB 检查）

本章节关注 C++ 标准符合性、废弃特性避免、未定义行为检查。

---

## Rule 4.1.1 — A program shall conform to ISO/IEC 14882:2017 (C++17)

- **Category**: Required
- **Analysis**: Undecidable, System
- **CWE**: CWE-710

### 原文要点
程序必须符合 C++17 标准。非标准扩展（gcc/Clang/MSVC 扩展）需避免。

### 检测点
- GCC 内建函数（`__builtin_*`）
- 编译器关键字（`__attribute__`、`__declspec`、`__cdecl`）
- 非标准类型（`__int128` 等）

### DSL 实现
```properties
family misra.compiler-extensions {
    __builtin_ffs, __builtin_clz, __builtin_ctz, __builtin_popcount,
    __builtin_expect, __builtin_prefetch, __builtin_memcpy,
    __builtin_memset, __builtin_memmove, __builtin_strlen,
    __builtin_strcmp, __builtin_strcpy, __builtin_strcat,
    __builtin_va_start, __builtin_va_end, __builtin_va_arg,
    __attribute__, __declspec, __forceinline, __restrict,
    __cdecl, __stdcall, __fastcall, __thiscall, __unaligned,
    __assume, __noop, __pragma
}

style MisraCpp_4_1_1 {
    description = "MISRA Rule 4.1.1: program shall conform to C++17 — no compiler extensions"
    severity    = MEDIUM
    message     = "MISRA Rule 4.1.1 compiler extension {function} at {file}:{line}"
    cwe         = "CWE-710"
    nodeType    = IASTIdExpression
    match {
        name in [misra.compiler-extensions]
    }
}
```

### 误报控制
- 排除 `__cplusplus`、`__FILE__`、`__LINE__` 等标准定义宏

### 用例
见 `testcases/4.1.1.cpp`

---

## Rule 4.1.2 — Deprecated features should not be used

- **Category**: Advisory
- **Analysis**: Decidable, Single Translation Unit
- **CWE**: CWE-477

### 原文要点
不应使用 C++17 已废弃的特性：throw 异常规范、std::auto_ptr、std::random_shuffle、std::bind1st 等。

### 检测点
- `auto_ptr` 的使用
- `std::random_shuffle` 调用
- 动态异常规范 `void f() throw(int)`

### DSL 实现
```properties
family misra.deprecated-features {
    auto_ptr, random_shuffle, bind1st, bind2nd, ptr_fun,
    mem_fun, mem_fun_ref, unary_function, binary_function,
    unary_negate, binary_negate, gets, strtok, strerror
}

style MisraCpp_4_1_2 {
    description = "MISRA Rule 4.1.2: deprecated features should not be used"
    severity    = LOW
    message     = "MISRA Rule 4.1.2 deprecated {name} at {file}:{line}"
    cwe         = "CWE-477"
    nodeType    = IASTIdExpression
    match {
        name in [misra.deprecated-features]
    }
}
```

### 用例
见 `testcases/4.1.2.cpp`

---

## Rule 4.1.3 — There shall be no occurrence of undefined or critical unspecified behaviour

- **Category**: Required
- **Analysis**: Undecidable, System
- **CWE**: CWE-758

### 原文要点
程序不得触发 UB 或关键的 unspecified behaviour。

### 检测点（部分可静态判定）
- 有符号整数溢出
- 空指针解引用
- 数组越界
- 严格别名规则违反
- 数据竞争（需 DFA）

### DSL 实现（部分）
```properties
flow MisraCpp_4_1_3 {
    description = "MISRA Rule 4.1.3: no undefined or critical unspecified behaviour"
    ruleType    = GENERIC_TAINT
    severity    = CRITICAL
    message     = "MISRA Rule 4.1.3 possible UB: {sink} at {file}:{line}"
    cwe         = "CWE-758"
    # 完整实现需要专门的 UB 检测 pass；此处只覆盖部分模式
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

> **注**：完整实现需要编译期抽象解释（如 CompCert 的形式化方法）或运行时 sanitizers（UBSan）。

### 用例
见 `testcases/4.1.3.cpp`

---

## Rule 4.6.1 — Operations on a memory location shall be sequenced appropriately

- **Category**: Required
- **Analysis**: Undecidable, System
- **CWE**: CWE-821

### 原文要点
同一内存位置的并发访问必须正确同步（避免数据竞争）。

### 检测点
- 共享变量未加锁访问
- 跨线程访问
- 原子操作不当

### DSL 实现
```properties
# 需 DFA + 线程分析
flow MisraCpp_4_6_1 {
    description = "MISRA Rule 4.6.1: operations on a memory location shall be sequenced"
    ruleType    = GENERIC_TAINT
    severity    = HIGH
    message     = "MISRA Rule 4.6.1 unsynchronized access at {file}:{line}"
    cwe         = "CWE-821"
    # 完整实现需线程逃逸分析
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例
见 `testcases/4.6.1.cpp`

---

## 本章 CWE 覆盖

- CWE-477（废弃函数）
- CWE-710（编码标准违反）
- CWE-758（未定义行为）
- CWE-821（同步错误）
