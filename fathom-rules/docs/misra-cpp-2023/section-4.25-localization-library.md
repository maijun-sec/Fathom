# Section 4.25 — Localization Library

> 源规范：MISRA-CPP-2023.pdf, p.212-214
> 条款数：3 Rule

---

## Rule 25.5.1 — The setlocale and std::locale::global functions shall not be called

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_25_5_1 {
    description = "MISRA Rule 25.5.1: setlocale / locale::global"
    severity    = HIGH
    message     = "MISRA Rule 25.5.1 {function} at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function in ["setlocale", "std::locale::global"]
    }
}
```

### 用例 `testcases/25.5.1.cpp`

---

## Rule 25.5.2 — Pointers returned by localeconv, getenv, setlocale, strerror shall only be used as const-qualified

- **Category**: Mandatory | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_25_5_2 {
    description = "MISRA Rule 25.5.2: locale pointers used as const"
    severity    = HIGH
    message     = "MISRA Rule 25.5.2 non-const use at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTBinaryExpression
    match {
        operator == "=" and
        rhs.type matches ".*localeconv|.*getenv|.*setlocale|.*strerror.*" and
        (not lhs.type matches ".*const.*")
    }
}
```

### 用例 `testcases/25.5.2.cpp`

---

## Rule 25.5.3 — Pointer returned by asctime, ctime, gmtime, localtime, localeconv, getenv, setlocale, strerror shall not be used after a subsequent call

- **Category**: Mandatory | **CWE**: CWE-758

### DSL 实现
需 DFA：跟踪这些函数的调用顺序。
```properties
flow MisraCpp_25_5_3 {
    description = "MISRA Rule 25.5.3: static-buffer pointer not reused"
    ruleType    = GENERIC_TAINT
    severity    = HIGH
    message     = "MISRA Rule 25.5.3 reuse of {function} pointer at {file}:{line}"
    cwe         = "CWE-758"
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/25.5.3.cpp`

---

## 本章 CWE 覆盖

- CWE-758（UB / 规范违反）
