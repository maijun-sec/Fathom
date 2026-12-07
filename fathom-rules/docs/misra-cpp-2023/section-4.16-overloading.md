# Section 4.16 — Overloading

> 源规范：MISRA-CPP-2023.pdf, p.166-168
> 条款数：3 Rule
> 主要检查类型：style

---

## Rule 16.5.1 — The logical AND and logical OR operators shall not be overloaded

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_16_5_1 {
    description = "MISRA Rule 16.5.1: && and || shall not be overloaded"
    severity    = HIGH
    message     = "MISRA Rule 16.5.1 overload of {name} at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTMethodDeclaration
    match {
        rawSignature matches ".*operator\\s*(&&|\\|\\|).*" or
        name in ["operator&&", "operator||"]
    }
}
```

### 用例 `testcases/16.5.1.cpp`

---

## Rule 16.5.2 — The address-of operator shall not be overloaded

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_16_5_2 {
    description = "MISRA Rule 16.5.2: operator& shall not be overloaded"
    severity    = HIGH
    message     = "MISRA Rule 16.5.2 operator& overload at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTMethodDeclaration
    match { name == "operator&" }
}
```

### 用例 `testcases/16.5.2.cpp`

---

## Rule 16.6.1 — Symmetrical operators should only be implemented as non-member functions

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_16_6_1 {
    description = "MISRA Rule 16.6.1: symmetrical operators as non-member"
    severity    = INFO
    message     = "MISRA Rule 16.6.1 {name} should be non-member at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTMethodDeclaration
    match {
        name matches "^operator[\\+\\-\\*/%=&\\^|<>]$" and
        (ancestor.kind == "ClassDeclaration" and
         not rawSignature matches ".*\\bfriend\\b.*")
    }
}
```

### 用例 `testcases/16.6.1.cpp`

---

## 本章 CWE 覆盖

- CWE-1006（Bad Coding Style）
