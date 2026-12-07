# Section 4.17 — Templates

> 源规范：MISRA-CPP-2023.pdf, p.169
> 条款数：1 Rule
> 主要检查类型：style

---

## Rule 17.8.1 — Function templates shall not be explicitly specialized

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_17_8_1 {
    description = "MISRA Rule 17.8.1: no explicit function template specialization"
    severity    = HIGH
    message     = "MISRA Rule 17.8.1 explicit specialization at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTFunctionDefinition
    match {
        kind == "FunctionTemplateSpecialization"
    }
}
```

### 用例 `testcases/17.8.1.cpp`

---

## 本章 CWE 覆盖

- CWE-1006（Bad Coding Style）
