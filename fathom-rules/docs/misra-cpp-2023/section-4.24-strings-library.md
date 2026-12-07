# Section 4.24 — Strings Library

> 源规范：MISRA-CPP-2023.pdf, p.210-211
> 条款数：2 Rule

---

## Rule 24.5.1 — The character handling functions from <cctype> and <cwctype> shall not be used

- **Category**: Required | **CWE**: CWE-242

### DSL 实现
```properties
family misra.cctype-functions {
    isalpha, isdigit, isxdigit, isalnum, ispunct, isgraph, isprint,
    islower, isupper, isspace, isblank, iscntrl, isascii, tolower, toupper
}

style MisraCpp_24_5_1 {
    description = "MISRA Rule 24.5.1: <cctype> / <cwctype> shall not be used"
    severity    = MEDIUM
    message     = "MISRA Rule 24.5.1 {function} at {file}:{line}"
    cwe         = "CWE-242"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.cctype-functions]
    }
}
```

### 用例 `testcases/24.5.1.cpp`

---

## Rule 24.5.2 — The C++ Standard Library functions memcpy, memmove and memcmp from <cstring> shall not be used

- **Category**: Required | **CWE**: CWE-120

### DSL 实现
```properties
style MisraCpp_24_5_2 {
    description = "MISRA Rule 24.5.2: memcpy/memmove/memcmp shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 24.5.2 {function} at {file}:{line}"
    cwe         = "CWE-120"
    nodeType    = IASTFunctionCallExpression
    match {
        function in ["memcpy", "memmove", "memcmp", "std::memcpy", "std::memmove", "std::memcmp"]
    }
}
```

### 用例 `testcases/24.5.2.cpp`

---

## 本章 CWE 覆盖

- CWE-120（Buffer Copy without Checking Size of Input）
- CWE-242（Use of Inherently Dangerous Function）
