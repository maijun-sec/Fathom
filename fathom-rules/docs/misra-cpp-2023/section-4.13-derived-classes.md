# Section 4.13 — Derived Classes

> 源规范：MISRA-CPP-2023.pdf, p.144-149
> 条款数：6 Rule
> 主要检查类型：style（virtual / override / final）

---

## Rule 13.1.1 — Classes should not be inherited virtually

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_13_1_1 {
    description = "MISRA Rule 13.1.1: virtual inheritance discouraged"
    severity    = INFO
    message     = "MISRA Rule 13.1.1 virtual inheritance at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTBaseSpecifier
    match { isVirtual == true }
}
```

### 用例 `testcases/13.1.1.cpp`

---

## Rule 13.1.2 — An accessible base class shall not be both virtual and non-virtual in the same hierarchy

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_13_1_2 {
    description = "MISRA Rule 13.1.2: base shall not be both virtual and non-virtual"
    severity    = HIGH
    message     = "MISRA Rule 13.1.2 mixed virtual base at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTBaseSpecifier
    match {
        # 跨类层级检查：基类在不同子类中 virtual 状态不一致
        isVirtual != previousSibling.isVirtual
    }
}
```

### 用例 `testcases/13.1.2.cpp`

---

## Rule 13.3.1 — User-declared member functions shall use virtual, override, final specifiers appropriately

- **Category**: Required | **CWE**: CWE-1059

### DSL 实现
```properties
style MisraCpp_13_3_1 {
    description = "MISRA Rule 13.3.1: virtual member functions shall use override/final"
    severity    = MEDIUM
    message     = "MISRA Rule 13.3.1 {name} missing override/final at {file}:{line}"
    cwe         = "CWE-1059"
    nodeType    = IASTMethodDeclaration
    match {
        (ancestor.kind == "ClassDeclaration" and
         ancestor.baseClass.hasMethod(name)) and
        (not (rawSignature matches ".*\\boverride\\b.*" or
              rawSignature matches ".*\\bfinal\\b.*"))
    }
}
```

### 用例 `testcases/13.3.1.cpp`

---

## Rule 13.3.2 — Parameters in an overriding virtual function shall not specify different default arguments

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_13_3_2 {
    description = "MISRA Rule 13.3.2: default args in override"
    severity    = HIGH
    message     = "MISRA Rule 13.3.2 default arg change in override at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTMethodDeclaration
    match {
        ancestor.kind == "ClassDeclaration" and
        hasDefaultArgument and
        ancestor.baseClass.method(name).hasDefaultArgument and
        defaultArg != baseMethod.defaultArg
    }
}
```

### 用例 `testcases/13.3.2.cpp`

---

## Rule 13.3.3 — The parameters in all declarations/overrides shall be either unnamed or have identical names

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_13_3_3 {
    description = "MISRA Rule 13.3.3: parameter names consistent"
    severity    = MEDIUM
    message     = "MISRA Rule 13.3.3 param name mismatch at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTMethodDeclaration
    match {
        ancestor.kind == "ClassDeclaration" and
        parameters[0].name != null and
        ancestor.baseClass.method(name).parameters[0].name != null and
        parameters[0].name != ancestor.baseClass.method(name).parameters[0].name
    }
}
```

### 用例 `testcases/13.3.3.cpp`

---

## Rule 13.3.4 — A comparison of a potentially virtual pointer to member function shall only be with nullptr

- **Category**: Required | **CWE**: CWE-1025

### DSL 实现
```properties
style MisraCpp_13_3_4 {
    description = "MISRA Rule 13.3.4: PMF comparison only with nullptr"
    severity    = MEDIUM
    message     = "MISRA Rule 13.3.4 PMF comparison at {file}:{line}"
    cwe         = "CWE-1025"
    nodeType    = IASTBinaryExpression
    match {
        operator in ["==", "!="] and
        (lhs.type matches ".*pointer to member.*" or
         rhs.type matches ".*pointer to member.*") and
        lhs.rawSignature != "nullptr" and rhs.rawSignature != "nullptr"
    }
}
```

### 用例 `testcases/13.3.4.cpp`

---

## 本章 CWE 覆盖

- CWE-1006（Bad Coding Style）
- CWE-1025（Comparison Using Wrong Factors）
- CWE-1059（Insufficient Technical Documentation）
- CWE-1079（Parent Class without Virtual Destructor）
