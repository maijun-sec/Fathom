# Section 4.26 — Containers Library

> 源规范：MISRA-CPP-2023.pdf, p.215
> 条款数：1 Rule

---

## Rule 26.3.1 — std::vector should not be specialized with bool

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_26_3_1 {
    description = "MISRA Rule 26.3.1: std::vector<bool> discouraged"
    severity    = LOW
    message     = "MISRA Rule 26.3.1 std::vector<bool> at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTTypeId
    match {
        rawSignature matches "std::vector\\s*<\\s*bool\\s*>" or
        rawSignature matches "std::vector\\s*<\\s*const\\s+bool\\s*>"
    }
}
```

### 用例 `testcases/26.3.1.cpp`

---

## 本章 CWE 覆盖

- CWE-1006（Bad Coding Style）
