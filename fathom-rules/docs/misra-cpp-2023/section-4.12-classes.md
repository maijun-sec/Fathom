# Section 4.12 — Classes

> 源规范：MISRA-CPP-2023.pdf, p.141-143
> 条款数：4 Rule
> 主要检查类型：style（位域 + union）

---

## Rule 12.2.1 — Bit-fields should not be declared

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_12_2_1 {
    description = "MISRA Rule 12.2.1: bit-fields discouraged"
    severity    = INFO
    message     = "MISRA Rule 12.2.1 bit-field '{name}' at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTFieldDeclaration
    match {
        isBitField == true
    }
}
```

### 用例 `testcases/12.2.1.cpp`

---

## Rule 12.2.2 — A bit-field shall have an appropriate type

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_12_2_2 {
    description = "MISRA Rule 12.2.2: bit-field type shall be appropriate"
    severity    = MEDIUM
    message     = "MISRA Rule 12.2.2 bit-field '{name}' type {type} at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFieldDeclaration
    match {
        isBitField == true and
        (not type matches ".*unsigned.*|.*bool.*|.*int(8|16|32|64)_t.*|uint.*_t")
    }
}
```

### 用例 `testcases/12.2.2.cpp`

---

## Rule 12.2.3 — A named bit-field with signed integer type shall not have a length of one bit

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_12_2_3 {
    description = "MISRA Rule 12.2.3: signed 1-bit bit-field not allowed"
    severity    = HIGH
    message     = "MISRA Rule 12.2.3 signed 1-bit bit-field '{name}' at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFieldDeclaration
    match {
        isBitField == true and
        bitFieldLength == 1 and
        type matches ".*\\bsigned\\b.*" and
        (not name.isUnnamed)
    }
}
```

### 用例 `testcases/12.2.3.cpp`

---

## Rule 12.3.1 — The union keyword shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_12_3_1 {
    description = "MISRA Rule 12.3.1: union shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 12.3.1 union '{name}' at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTCompositeType
    match { kind == "Union" }
}
```

### 用例 `testcases/12.3.1.cpp`

---

## 本章 CWE 覆盖

- CWE-758（UB / 规范违反）
- CWE-1006（Bad Coding Style）
