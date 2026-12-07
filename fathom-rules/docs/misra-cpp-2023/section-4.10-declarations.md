# Section 4.10 — Declarations

> 源规范：MISRA-CPP-2023.pdf, p.127-134
> 条款数：8 Rule
> 主要检查类型：style（声明风格）

---

## Rule 10.0.1 — A declaration should not declare more than one variable

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_10_0_1 {
    description = "MISRA Rule 10.0.1: a declaration should declare one variable"
    severity    = INFO
    message     = "MISRA Rule 10.0.1 multi-variable declaration at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTSimpleDeclaration
    match {
        kind == "SimpleDeclaration" and
        declarators.size > 1
    }
}
```

### 用例 `testcases/10.0.1.cpp`

---

## Rule 10.1.1 — Pointer/lvalue reference parameter should be const-qualified

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_10_1_1 {
    description = "MISRA Rule 10.1.1: pointer/ref param should be const where appropriate"
    severity    = LOW
    message     = "MISRA Rule 10.1.1 non-const parameter '{name}' at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTParameterDeclaration
    match {
        (type matches ".*[a-zA-Z]+\\s*\\*.*" or
         type matches ".*[a-zA-Z]+\\s*&.*") and
        (not type matches ".*\\bconst\\b.*")
    }
}
```

### 用例 `testcases/10.1.1.cpp`

---

## Rule 10.1.2 — The volatile qualifier shall be used appropriately

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_10_1_2 {
    description = "MISRA Rule 10.1.2: volatile used appropriately"
    severity    = MEDIUM
    message     = "MISRA Rule 10.1.2 inappropriate volatile at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTSimpleDeclaration
    match {
        type matches ".*\\bvolatile\\b.*" and
        # 启发式：volatile 只对硬件寄存器、信号处理变量合适
        (not name matches ".*reg.*|.*flag.*|.*hw.*")
    }
}
```

### 用例 `testcases/10.1.2.cpp`

---

## Rule 10.2.1 — An enumeration shall be defined with an explicit underlying type

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_10_2_1 {
    description = "MISRA Rule 10.2.1: enum shall have explicit underlying type"
    severity    = MEDIUM
    message     = "MISRA Rule 10.2.1 enum without underlying type at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTEnumeration
    match {
        kind == "Enumeration" and
        underlyingType == null
    }
}
```

### 用例 `testcases/10.2.1.cpp`

---

## Rule 10.2.2 — Unscoped enumerations should not be declared

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_10_2_2 {
    description = "MISRA Rule 10.2.2: unscoped enum discouraged"
    severity    = LOW
    message     = "MISRA Rule 10.2.2 unscoped enum '{name}' at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTEnumeration
    match {
        kind == "Enumeration" and
        (not rawSignature matches ".*\\benum\\s+class\\b.*") and
        (not rawSignature matches ".*\\benum\\s+struct\\b.*")
    }
}
```

### 用例 `testcases/10.2.2.cpp`

---

## Rule 10.2.3 — The numeric value of an unscoped enumeration with no fixed underlying type shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_10_2_3 {
    description = "MISRA Rule 10.2.3: numeric value of unscoped enum"
    severity    = MEDIUM
    message     = "MISRA Rule 10.2.3 numeric value of enum '{name}' at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTCastExpression
    match {
        castType == "static_cast" and
        targetType matches "int(8|16|32|64)_t|int|long" and
        operand.type matches ".*enum.*" and
        (not operand.type matches ".*class.*")
    }
}
```

### 用例 `testcases/10.2.3.cpp`

---

## Rule 10.3.1 — There should be no unnamed namespaces in header files

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_10_3_1 {
    description = "MISRA Rule 10.3.1: no unnamed namespaces in headers"
    severity    = LOW
    message     = "MISRA Rule 10.3.1 unnamed namespace in header at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTNamespaceDefinition
    match {
        name == "" and
        (file endWith ".h" or file endWith ".hpp" or file endWith ".hxx")
    }
}
```

### 用例 `testcases/10.3.1.cpp`

---

## Rule 10.4.1 — The asm declaration shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_10_4_1 {
    description = "MISRA Rule 10.4.1: asm declaration shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 10.4.1 inline asm at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTASMDeclaration
    match { kind == "ASMDeclaration" }
}
```

### 用例 `testcases/10.4.1.cpp`

---

## 本章 CWE 覆盖

- CWE-758（Undefined Behavior / 规范违反）
- CWE-1006（Bad Coding Style）
