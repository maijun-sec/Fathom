# Section 4.11 — Declarators

> 源规范：MISRA-CPP-2023.pdf, p.135-140
> 条款数：5 Rule
> 主要检查类型：style + flow（未初始化读取）

---

## Rule 11.3.1 — Variables of array type should not be declared

- **Category**: Advisory | **CWE**: CWE-119

### DSL 实现
```properties
style MisraCpp_11_3_1 {
    description = "MISRA Rule 11.3.1: array variables discouraged"
    severity    = INFO
    message     = "MISRA Rule 11.3.1 array declaration at {file}:{line}"
    cwe         = "CWE-119"
    nodeType    = IASTArrayDeclarator
    match { kind == "ArrayDeclarator" }
}
```

### 用例 `testcases/11.3.1.cpp`

---

## Rule 11.3.2 — The declaration of an object should contain no more than two levels of pointer indirection

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_11_3_2 {
    description = "MISRA Rule 11.3.2: at most 2 levels of indirection"
    severity    = LOW
    message     = "MISRA Rule 11.3.2 deep pointer indirection at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTDeclarator
    match {
        pointerLevels > 2
    }
}
```

### 用例 `testcases/11.3.2.cpp`

---

## Rule 11.6.1 — All variables should be initialized

- **Category**: Advisory | **CWE**: CWE-456 / CWE-457

### DSL 实现
```properties
style MisraCpp_11_6_1 {
    description = "MISRA Rule 11.6.1: all variables should be initialized"
    severity    = LOW
    message     = "MISRA Rule 11.6.1 uninitialized '{name}' at {file}:{line}"
    cwe         = "CWE-457"
    nodeType    = IASTSimpleDeclaration
    match {
        kind == "SimpleDeclaration" and
        initializer == null and
        (not rawSignature matches ".*\\bextern\\b.*")
    }
}
```

### 用例 `testcases/11.6.1.cpp`

---

## Rule 11.6.2 — The value of an object must not be read before it has been set

- **Category**: Mandatory | **CWE**: CWE-457

### DSL 实现
需数据流：DU 链 / UR 异常检测
```properties
flow MisraCpp_11_6_2 {
    description = "MISRA Rule 11.6.2: value must not be read before set"
    ruleType    = GENERIC_TAINT
    severity    = CRITICAL
    message     = "MISRA Rule 11.6.2 uninitialized read at {file}:{line}"
    cwe         = "CWE-457"
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/11.6.2.cpp`

---

## Rule 11.6.3 — Within an enumerator list, the value of an implicitly-specified enumeration constant shall be unique

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_11_6_3 {
    description = "MISRA Rule 11.6.3: implicit enum values unique"
    severity    = MEDIUM
    message     = "MISRA Rule 11.6.3 duplicate implicit enum value at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTEnumerator
    match {
        initializer == null and
        # 启发式：上一行同 enum 无 = 值时
        (not (previousSibling.initializer == null and
              previousSibling.name != name))
    }
}
```

### 用例 `testcases/11.6.3.cpp`

---

## 本章 CWE 覆盖

- CWE-119（Buffer Error）
- CWE-456（Missing Initialization）
- CWE-457（Use of Uninitialized Variable）
- CWE-758（UB / 规范违反）
- CWE-1006（Bad Coding Style）
