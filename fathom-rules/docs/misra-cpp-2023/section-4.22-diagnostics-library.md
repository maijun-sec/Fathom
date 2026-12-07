# Section 4.22 — Diagnostics Library

> 源规范：MISRA-CPP-2023.pdf, p.206-207
> 条款数：2 Rule

---

## Rule 22.3.1 — The assert macro shall not be used with a constant-expression

- **Category**: Required | **CWE**: CWE-617

### DSL 实现
```properties
style MisraCpp_22_3_1 {
    description = "MISRA Rule 22.3.1: assert with constant-expression"
    severity    = LOW
    message     = "MISRA Rule 22.3.1 assert(constant) at {file}:{line}"
    cwe         = "CWE-617"
    nodeType    = IASTFunctionCallExpression
    match {
        function == "assert" and
        argument.rawSignature matches "^(true|false|0|1|TRUE|FALSE)$"
    }
}
```

### 用例 `testcases/22.3.1.cpp`

---

## Rule 22.4.1 — The literal value zero shall be the only value assigned to errno

- **Category**: Required | **CWE**: CWE-754

### DSL 实现
```properties
style MisraCpp_22_4_1 {
    description = "MISRA Rule 22.4.1: only zero may be assigned to errno"
    severity    = MEDIUM
    message     = "MISRA Rule 22.4.1 non-zero errno assign at {file}:{line}"
    cwe         = "CWE-754"
    nodeType    = IASTBinaryExpression
    match {
        operator == "=" and
        lhs.name == "errno" and
        rhs.rawSignature != "0"
    }
}
```

### 用例 `testcases/22.4.1.cpp`

---

## 本章 CWE 覆盖

- CWE-617（Reachable Assertion）
- CWE-754（Improper Check for Unusual or Exceptional Conditions）
