# Section 4.23 — General Utilities Library

> 源规范：MISRA-CPP-2023.pdf, p.208-209
> 条款数：1 Rule

---

## Rule 23.11.1 — The raw pointer constructors of std::shared_ptr and std::unique_ptr should not be used

- **Category**: Advisory | **CWE**: CWE-762

### DSL 实现
```properties
style MisraCpp_23_11_1 {
    description = "MISRA Rule 23.11.1: raw pointer ctor of smart_ptr"
    severity    = LOW
    message     = "MISRA Rule 23.11.1 raw-pointer smart_ptr ctor at {file}:{line}"
    cwe         = "CWE-762"
    nodeType    = IASTNewExpression
    match {
        (ancestor.type matches "shared_ptr<.*>" or
         ancestor.type matches "unique_ptr<.*>") and
        ancestor.callStyle == "ctor"
    }
}
```

### 用例 `testcases/23.11.1.cpp`

---

## 本章 CWE 覆盖

- CWE-762（Mismatched Memory Management Routines）
