# Section 4.14 — Member Access Control

> 源规范：MISRA-CPP-2023.pdf, p.150
> 条款数：1 Rule
> 主要检查类型：style

---

## Rule 14.1.1 — Non-static data members should be either all private or all public

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_14_1_1 {
    description = "MISRA Rule 14.1.1: data members all public or all private"
    severity    = INFO
    message     = "MISRA Rule 14.1.1 mixed access in {class} at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTFieldDeclaration
    match {
        hasPublic and hasPrivate and
        # 在同一个类中混用
        ancestor.accessSpecifiers.size > 1
    }
}
```

### 用例 `testcases/14.1.1.cpp`

---

## 本章 CWE 覆盖

- CWE-1006（Bad Coding Style）
