# Section 4.7 — Standard Conversions

> 源规范：MISRA-CPP-2023.pdf, p.70-86
> 条款数：9 Rule
> 主要检查类型：style（类型转换检查）

本章节关注内置类型的标准转换规则。

---

## Rule 7.0.1 — There shall be no conversion from type bool

- **Category**: Required | **CWE**: CWE-704

### 检测点
- `int x = bool_var;`
- `if (bool_var)` 隐式转换（合规，bool 自身条件）vs `if ((bool)x)`
- 函数参数：传递 bool 给 int 参数

### DSL 实现
```properties
style MisraCpp_7_0_1 {
    description = "MISRA Rule 7.0.1: no conversion from type bool"
    severity    = MEDIUM
    message     = "MISRA Rule 7.0.1 implicit conversion from bool at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTImplicitConversion
    match {
        fromType == "bool" and
        toType != "bool"
    }
}
```

### 用例 `testcases/7.0.1.cpp`

---

## Rule 7.0.2 — There shall be no conversion to type bool

- **Category**: Required | **CWE**: CWE-704

### 检测点
- `bool b = int_var;`
- `if (int_var)` —— 整数到 bool 隐式转换

### DSL 实现
```properties
style MisraCpp_7_0_2 {
    description = "MISRA Rule 7.0.2: no conversion to type bool"
    severity    = MEDIUM
    message     = "MISRA Rule 7.0.2 implicit conversion to bool at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTImplicitConversion
    match {
        toType == "bool" and
        fromType != "bool"
    }
}
```

### 用例 `testcases/7.0.2.cpp`

---

## Rule 7.0.3 — The numerical value of a character shall not be used

- **Category**: Required | **CWE**: CWE-704

### 检测点
- `int x = 'A';` —— 字符字面量转 int
- 在算术表达式中使用 `char` 变量

### DSL 实现
```properties
style MisraCpp_7_0_3 {
    description = "MISRA Rule 7.0.3: numerical value of character shall not be used"
    severity    = MEDIUM
    message     = "MISRA Rule 7.0.3 char used in arithmetic at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTBinaryExpression
    match {
        (operator in ["+", "-", "*", "/", "%"]) and
        ((lhs.type matches "char|wchar_t|char8_t|char16_t|char32_t") or
         (rhs.type matches "char|wchar_t|char8_t|char16_t|char32_t"))
    }
}
```

### 用例 `testcases/7.0.3.cpp`

---

## Rule 7.0.4 — The operands of bitwise operators and shift operators shall be appropriate

- **Category**: Required | **CWE**: CWE-704

### 检测点
位操作（`&` `|` `^` `~` `<<` `>>`）的操作数应为无符号整型。

### DSL 实现
```properties
style MisraCpp_7_0_4 {
    description = "MISRA Rule 7.0.4: bitwise / shift operands shall be unsigned"
    severity    = MEDIUM
    message     = "MISRA Rule 7.0.4 bitwise/shift on signed operand at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTBinaryExpression
    match {
        operator in ["&", "|", "^", "<<", ">>"] and
        ((lhs.type matches "int(?!.*\\bunsigned\\b).*") or
         (rhs.type matches "int(?!.*\\bunsigned\\b).*"))
    }
}
```

### 用例 `testcases/7.0.4.cpp`

---

## Rule 7.0.5 — Integral promotion and the usual arithmetic conversions shall not change the signedness or the type category of an operand

- **Category**: Required | **CWE**: CWE-704

### 检测点
混合 signed/unsigned 比较或运算。

### DSL 实现
```properties
style MisraCpp_7_0_5 {
    description = "MISRA Rule 7.0.5: no signedness change in promotion/conversion"
    severity    = MEDIUM
    message     = "MISRA Rule 7.0.5 signedness mismatch at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTBinaryExpression
    match {
        (lhs.type matches ".*signed.*" and rhs.type matches ".*unsigned.*") or
        (lhs.type matches ".*unsigned.*" and rhs.type matches ".*signed.*")
    }
}
```

### 用例 `testcases/7.0.5.cpp`

---

## Rule 7.0.6 — Assignment between numeric types shall be appropriate

- **Category**: Required | **CWE**: CWE-704

### 检测点
- 浮点赋给整型
- 较窄类型赋给较宽类型（信息丢失）

### DSL 实现
```properties
style MisraCpp_7_0_6 {
    description = "MISRA Rule 7.0.6: numeric assignment shall be appropriate"
    severity    = MEDIUM
    message     = "MISRA Rule 7.0.6 inappropriate numeric assignment at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTBinaryExpression
    match {
        operator == "=" and
        ((rhs.type matches "double|float" and lhs.type matches "int.*") or
         (rhs.type matches "int(8|16|32)_t" and lhs.type matches "int8_t"))
    }
}
```

### 用例 `testcases/7.0.6.cpp`

---

## Rule 7.11.1 — nullptr shall be the only form of the null-pointer-constant

- **Category**: Required | **CWE**: CWE-758

### 检测点
- `int* p = 0;` 或 `int* p = NULL;`
- 函数参数中传 `0` 给指针形参

### DSL 实现
```properties
style MisraCpp_7_11_1 {
    description = "MISRA Rule 7.11.1: nullptr shall be the only null-pointer-constant"
    severity    = HIGH
    message     = "MISRA Rule 7.11.1 use of 0/NULL for null pointer at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTBinaryExpression
    match {
        operator == "=" and
        (lhs.type matches ".*\\*.*" or lhs.type matches ".*pointer.*") and
        (rhs.rawSignature == "0" or
         rhs.rawSignature == "NULL")
    }
}
```

### 用例 `testcases/7.11.1.cpp`

---

## Rule 7.11.2 — An array passed as a function argument shall not decay to a pointer

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_7_11_2 {
    description = "MISRA Rule 7.11.2: array argument shall not decay to pointer"
    severity    = LOW
    message     = "MISRA Rule 7.11.2 array-to-pointer decay at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        argument.type matches ".*\\[\\d+\\].*" and
        parameter.type matches ".*\\*.*"
    }
}
```

### 用例 `testcases/7.11.2.cpp`

---

## Rule 7.11.3 — A conversion from function type to pointer-to-function type shall only occur in appropriate contexts

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_7_11_3 {
    description = "MISRA Rule 7.11.3: function-to-pointer conversion only in appropriate contexts"
    severity    = LOW
    message     = "MISRA Rule 7.11.3 function-to-pointer conversion at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTImplicitConversion
    match {
        fromType matches ".*\\(.*\\).*" and  # function type
        toType matches ".*\\(\\*.*\\).*"     # pointer to function
    }
}
```

### 用例 `testcases/7.11.3.cpp`

---

## 本章 CWE 覆盖

- CWE-704（Incorrect Type Conversion or Cast）
- CWE-758（Undefined Behavior / 规范违反）
