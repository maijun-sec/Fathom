# Section 4.8 — Expressions

> 源规范：MISRA-CPP-2023.pdf, p.87-112
> 条款数：24 Rule
> 主要检查类型：style（表达式模式 + cast + 操作符）

本章节主要约束表达式的形态、cast 用法、操作符选用。

---

## Rule 8.0.1 — Parentheses should be used to make meaning explicit

- **Category**: Advisory | **CWE**: CWE-783

### 检测点
混合操作符优先级可能导致误读的表达式（`a + b * c` 取决于优先级）。

### DSL 实现
```properties
style MisraCpp_8_0_1 {
    description = "MISRA Rule 8.0.1: use parentheses to clarify precedence"
    severity    = INFO
    message     = "MISRA Rule 8.0.1: consider parentheses at {file}:{line}"
    cwe         = "CWE-783"
    nodeType    = IASTBinaryExpression
    match {
        # 启发式：混合算术 + 位运算 + 关系 + 逻辑
        operator in ["+", "-", "*", "/", "%", "&", "|", "^"] and
        (child.kind == "BinaryExpression" and
         child.operator in ["<", ">", "==", "!=", "<=", ">=", "&&", "||"])
    }
}
```

### 用例 `testcases/8.0.1.cpp`

---

## Rule 8.1.1 — A non-transient lambda shall not implicitly capture this

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_8_1_1 {
    description = "MISRA Rule 8.1.1: non-transient lambda shall not implicitly capture this"
    severity    = MEDIUM
    message     = "MISRA Rule 8.1.1 implicit [=] capture of this at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTLambdaExpression
    match {
        # 启发式：[=] 形式且出现在 non-transient context
        capture == "=" and
        parent.kind in ["VariableDeclaration", "FunctionDeclaration"]
    }
}
```

### 用例 `testcases/8.1.1.cpp`

---

## Rule 8.1.2 — Variables should be captured explicitly in a non-transient lambda

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_8_1_2 {
    description = "MISRA Rule 8.1.2: capture variables explicitly"
    severity    = INFO
    message     = "MISRA Rule 8.1.2 implicit capture at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTLambdaExpression
    match {
        capture in ["=", "&"]
    }
}
```

### 用例 `testcases/8.1.2.cpp`

---

## Rule 8.2.1 — A virtual base class shall only be cast to a derived class by means of dynamic_cast

- **Category**: Required | **CWE**: CWE-843

### DSL 实现
```properties
style MisraCpp_8_2_1 {
    description = "MISRA Rule 8.2.1: virtual base cast only via dynamic_cast"
    severity    = HIGH
    message     = "MISRA Rule 8.2.1 virtual base cast at {file}:{line}"
    cwe         = "CWE-843"
    nodeType    = IASTCastExpression
    match {
        castType == "static_cast" and
        operand.type matches ".*virtual.*" and
        targetType matches ".*derived.*"
    }
}
```

### 用例 `testcases/8.2.1.cpp`

---

## Rule 8.2.2 — C-style casts and functional notation casts shall not be used

- **Category**: Required | **CWE**: CWE-704

### DSL 实现
```properties
style MisraCpp_8_2_2 {
    description = "MISRA Rule 8.2.2: C-style and functional-notation casts not allowed"
    severity    = HIGH
    message     = "MISRA Rule 8.2.2 C-style cast at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTCastExpression
    match {
        castType == "c-style" or
        castType == "functional"
    }
}
```

### 用例 `testcases/8.2.2.cpp`

---

## Rule 8.2.3 — A cast shall not remove any const or volatile qualification

- **Category**: Required | **CWE**: CWE-704

### DSL 实现
```properties
style MisraCpp_8_2_3 {
    description = "MISRA Rule 8.2.3: cast shall not remove const/volatile"
    severity    = HIGH
    message     = "MISRA Rule 8.2.3 const/volatile cast at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTCastExpression
    match {
        castType == "const_cast" or
        (castType == "static_cast" and
         operand.type.matches ".*const.*" and
         (not targetType.matches ".*const.*"))
    }
}
```

### 用例 `testcases/8.2.3.cpp`

---

## Rule 8.2.4 — Casts shall not be performed between a pointer to function and any other type

- **Category**: Required | **CWE**: CWE-704

### DSL 实现
```properties
style MisraCpp_8_2_4 {
    description = "MISRA Rule 8.2.4: no cast between function pointer and other type"
    severity    = HIGH
    message     = "MISRA Rule 8.2.4 function-pointer cast at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTCastExpression
    match {
        (operand.type matches ".*\\(\\*.*\\).*" and
         (not targetType matches ".*\\(\\*.*\\).*")) or
        (targetType matches ".*\\(\\*.*\\).*" and
         (not operand.type matches ".*\\(\\*.*\\).*"))
    }
}
```

### 用例 `testcases/8.2.4.cpp`

---

## Rule 8.2.5 — reinterpret_cast shall not be used

- **Category**: Required | **CWE**: CWE-843

### DSL 实现
```properties
style MisraCpp_8_2_5 {
    description = "MISRA Rule 8.2.5: reinterpret_cast shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 8.2.5 reinterpret_cast at {file}:{line}"
    cwe         = "CWE-843"
    nodeType    = IASTCastExpression
    match {
        castType == "reinterpret_cast"
    }
}
```

### 用例 `testcases/8.2.5.cpp`

---

## Rule 8.2.6 — An object with integral, enumerated, or pointer to void type shall not be cast to a pointer type

- **Category**: Required | **CWE**: CWE-704

### DSL 实现
```properties
style MisraCpp_8_2_6 {
    description = "MISRA Rule 8.2.6: integer/enum/void* to pointer cast not allowed"
    severity    = HIGH
    message     = "MISRA Rule 8.2.6 int-to-pointer cast at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTCastExpression
    match {
        (operand.type matches "int.*|enum.*|void\\*") and
        targetType matches ".*\\*.*"
    }
}
```

### 用例 `testcases/8.2.6.cpp`

---

## Rule 8.2.7 — A cast should not convert a pointer type to an integral type

- **Category**: Advisory | **CWE**: CWE-704

### DSL 实现
```properties
style MisraCpp_8_2_7 {
    description = "MISRA Rule 8.2.7: pointer-to-integral cast discouraged"
    severity    = LOW
    message     = "MISRA Rule 8.2.7 pointer to integer cast at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTCastExpression
    match {
        operand.type matches ".*\\*.*" and
        targetType matches "int.*|uint.*|long.*"
    }
}
```

### 用例 `testcases/8.2.7.cpp`

---

## Rule 8.2.8 — An object pointer type shall not be cast to an integral type other than std::uintptr_t or std::intptr_t

- **Category**: Required | **CWE**: CWE-704

### DSL 实现
```properties
style MisraCpp_8_2_8 {
    description = "MISRA Rule 8.2.8: object pointer to non-intptr_t integral not allowed"
    severity    = HIGH
    message     = "MISRA Rule 8.2.8 pointer to non-intptr_t integer at {file}:{line}"
    cwe         = "CWE-704"
    nodeType    = IASTCastExpression
    match {
        operand.type matches ".*\\*.*" and
        targetType matches "int(?!ptr).*|uint(?!ptr).*|long(?!long).*"
    }
}
```

### 用例 `testcases/8.2.8.cpp`

---

## Rule 8.2.9 — The operand to typeid shall not be an expression of polymorphic class type

- **Category**: Required | **CWE**: CWE-843

### DSL 实现
```properties
style MisraCpp_8_2_9 {
    description = "MISRA Rule 8.2.9: typeid operand shall not be polymorphic"
    severity    = MEDIUM
    message     = "MISRA Rule 8.2.9 typeid on polymorphic class at {file}:{line}"
    cwe         = "CWE-843"
    nodeType    = IASTTypeIdExpression
    match {
        operand.type hasVirtualFunction == true
    }
}
```

### 用例 `testcases/8.2.9.cpp`

---

## Rule 8.2.10 — Functions shall not call themselves, either directly or indirectly

- **Category**: Required | **CWE**: CWE-674

### DSL 实现
需 DFA / call graph 分析：
```properties
flow MisraCpp_8_2_10 {
    description = "MISRA Rule 8.2.10: no direct or indirect recursion"
    ruleType    = GENERIC_TAINT
    severity    = MEDIUM
    message     = "MISRA Rule 8.2.10 recursion detected: {function} at {file}:{line}"
    cwe         = "CWE-674"
    # 完整实现需要 call graph cycle detection
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/8.2.10.cpp`

---

## Rule 8.2.11 — An argument passed via ellipsis shall have an appropriate type

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_8_2_11 {
    description = "MISRA Rule 8.2.11: ellipsis argument type shall be appropriate"
    severity    = MEDIUM
    message     = "MISRA Rule 8.2.11 inappropriate ellipsis argument at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function.isVariadic == true and
        argument.type matches ".*class.*"  # 类类型传给 ...
    }
}
```

### 用例 `testcases/8.2.11.cpp`

---

## Rule 8.3.1 — The built-in unary - operator should not be applied to unsigned

- **Category**: Advisory | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_8_3_1 {
    description = "MISRA Rule 8.3.1: unary - on unsigned"
    severity    = LOW
    message     = "MISRA Rule 8.3.1 unary minus on unsigned at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTUnaryExpression
    match {
        operator == "-" and operand.type matches ".*unsigned.*"
    }
}
```

### 用例 `testcases/8.3.1.cpp`

---

## Rule 8.3.2 — The built-in unary + operator should not be used

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_8_3_2 {
    description = "MISRA Rule 8.3.2: unary + should not be used"
    severity    = INFO
    message     = "MISRA Rule 8.3.2 unary plus at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTUnaryExpression
    match {
        operator == "+"
    }
}
```

### 用例 `testcases/8.3.2.cpp`

---

## Rule 8.7.1 — Pointer arithmetic shall not form an invalid pointer

- **Category**: Required | **CWE**: CWE-119

### DSL 实现
```properties
style MisraCpp_8_7_1 {
    description = "MISRA Rule 8.7.1: pointer arithmetic shall not form invalid pointer"
    severity    = HIGH
    message     = "MISRA Rule 8.7.1 pointer arithmetic at {file}:{line}"
    cwe         = "CWE-119"
    nodeType    = IASTBinaryExpression
    match {
        (operator in ["+", "-"]) and
        ((lhs.type matches ".*\\*.*" and rhs.type matches "int.*") or
         (lhs.type matches "int.*" and rhs.type matches ".*\\*.*"))
    }
}
```

### 用例 `testcases/8.7.1.cpp`

---

## Rule 8.7.2 — Subtraction between pointers shall only be applied to pointers that address elements of the same array

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_8_7_2 {
    description = "MISRA Rule 8.7.2: pointer subtraction only in same array"
    severity    = HIGH
    message     = "MISRA Rule 8.7.2 pointer subtraction at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTBinaryExpression
    match {
        operator == "-" and
        lhs.type matches ".*\\*.*" and rhs.type matches ".*\\*.*"
    }
}
```

### 用例 `testcases/8.7.2.cpp`

---

## Rule 8.9.1 — The built-in relational operators >, >=, <, <= shall not be applied to objects of pointer type

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_8_9_1 {
    description = "MISRA Rule 8.9.1: relational operators on pointer type"
    severity    = MEDIUM
    message     = "MISRA Rule 8.9.1 relational on pointer at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTBinaryExpression
    match {
        operator in [">", ">=", "<", "<="] and
        (lhs.type matches ".*\\*.*" or rhs.type matches ".*\\*.*")
    }
}
```

### 用例 `testcases/8.9.1.cpp`

---

## Rule 8.14.1 — The right-hand operand of && / || should not contain persistent side effects

- **Category**: Advisory | **CWE**: CWE-480

### DSL 实现
```properties
style MisraCpp_8_14_1 {
    description = "MISRA Rule 8.14.1: side effects in RHS of && / ||"
    severity    = INFO
    message     = "MISRA Rule 8.14.1 RHS side effect at {file}:{line}"
    cwe         = "CWE-480"
    nodeType    = IASTBinaryExpression
    match {
        operator in ["&&", "||"] and
        rhs.kind == "BinaryExpression" and
        rhs.operator in ["=", "+=", "-=", "*=", "/=", "++", "--"]
    }
}
```

### 用例 `testcases/8.14.1.cpp`

---

## Rule 8.18.1 — An object or subobject must not be copied to an overlapping object

- **Category**: Mandatory | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_8_18_1 {
    description = "MISRA Rule 8.18.1: no copy to overlapping object"
    severity    = CRITICAL
    message     = "MISRA Rule 8.18.1 overlapping copy at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [memcpy, memmove, std::memcpy, std::memmove] and
        argument[0] overlaps argument[1]
    }
}
```

### 用例 `testcases/8.18.1.cpp`

---

## Rule 8.18.2 — The result of an assignment operator should not be used

- **Category**: Advisory | **CWE**: CWE-481

### DSL 实现
```properties
style MisraCpp_8_18_2 {
    description = "MISRA Rule 8.18.2: result of assignment used"
    severity    = INFO
    message     = "MISRA Rule 8.18.2 assignment-as-expression at {file}:{line}"
    cwe         = "CWE-481"
    nodeType    = IASTBinaryExpression
    match {
        operator == "=" and
        (parent.kind == "BinaryExpression" or
         parent.kind == "IfStatement" or
         parent.kind == "WhileStatement")
    }
}
```

### 用例 `testcases/8.18.2.cpp`

---

## Rule 8.19.1 — The comma operator should not be used

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_8_19_1 {
    description = "MISRA Rule 8.19.1: comma operator"
    severity    = INFO
    message     = "MISRA Rule 8.19.1 comma operator at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTBinaryExpression
    match {
        operator == ","
    }
}
```

### 用例 `testcases/8.19.1.cpp`

---

## Rule 8.20.1 — An unsigned arithmetic operation with constant operands should not wrap

- **Category**: Advisory | **CWE**: CWE-190

### DSL 实现
```properties
style MisraCpp_8_20_1 {
    description = "MISRA Rule 8.20.1: unsigned constant wrap"
    severity    = INFO
    message     = "MISRA Rule 8.20.1 possible unsigned wrap at {file}:{line}"
    cwe         = "CWE-190"
    nodeType    = IASTBinaryExpression
    match {
        operand.type matches ".*unsigned.*" and
        (lhs.rawSignature matches "^[0-9]+$" and rhs.rawSignature matches "^[0-9]+$")
    }
}
```

### 用例 `testcases/8.20.1.cpp`

---

## 本章 CWE 覆盖

- CWE-119（Buffer Error）
- CWE-190（Integer Overflow）
- CWE-480（Use of Incorrect Operator）
- CWE-481（Assigning Instead of Comparing）
- CWE-674（Uncontrolled Recursion）
- CWE-704（Incorrect Type Conversion）
- CWE-758（UB / 规范违反）
- CWE-783（Operator Precedence Logic Error）
- CWE-843（Access of Resource Using Incompatible Type）
- CWE-1006（Bad Coding Style）
