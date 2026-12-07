# Section 4.28 — Algorithms Library

> 源规范：MISRA-CPP-2023.pdf, p.216-220
> 条款数：5 Rule

---

## Rule 28.3.1 — Predicates shall not have persistent side effects

- **Category**: Required | **CWE**: CWE-480

### DSL 实现
```properties
style MisraCpp_28_3_1 {
    description = "MISRA Rule 28.3.1: predicate with side effects"
    severity    = MEDIUM
    message     = "MISRA Rule 28.3.1 side-effect predicate at {file}:{line}"
    cwe         = "CWE-480"
    nodeType    = IASTLambdaExpression
    match {
        body contains assignment or
        body contains ++/-- on captured or
        body calls stateful function
    }
}
```

### 用例 `testcases/28.3.1.cpp`

---

## Rule 28.6.1 — The argument to std::move shall be a non-const lvalue

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_28_6_1 {
    description = "MISRA Rule 28.6.1: std::move arg shall be non-const lvalue"
    severity    = HIGH
    message     = "MISRA Rule 28.6.1 std::move of const or rvalue at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function in ["std::move", "move"] and
        (argument.isConst == true or argument.isRvalue == true)
    }
}
```

### 用例 `testcases/28.6.1.cpp`

---

## Rule 28.6.2 — Forwarding references and std::forward shall be used together

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_28_6_2 {
    description = "MISRA Rule 28.6.2: forwarding ref / std::forward paired"
    severity    = HIGH
    message     = "MISRA Rule 28.6.2 forward misuse at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function in ["std::forward", "forward"] and
        (ancestor.parameter.kind != "forwarding-reference" or
         argument.kind != "rvalue")
    }
}
```

### 用例 `testcases/28.6.2.cpp`

---

## Rule 28.6.3 — An object shall not be used while in a potentially moved-from state

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
需 DFA：跟踪 moved-from 状态
```properties
flow MisraCpp_28_6_3 {
    description = "MISRA Rule 28.6.3: no use after move"
    ruleType    = GENERIC_TAINT
    severity    = HIGH
    message     = "MISRA Rule 28.6.3 use after move at {file}:{line}"
    cwe         = "CWE-758"
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/28.6.3.cpp`

---

## Rule 28.6.4 — The result of std::remove, std::remove_if, std::unique and empty shall be used

- **Category**: Required | **CWE**: CWE-252

### DSL 实现
```properties
style MisraCpp_28_6_4 {
    description = "MISRA Rule 28.6.4: result of remove/unique/empty used"
    severity    = MEDIUM
    message     = "MISRA Rule 28.6.4 unused result of {function} at {file}:{line}"
    cwe         = "CWE-252"
    nodeType    = IASTFunctionCallExpression
    match {
        function in ["std::remove", "remove", "std::remove_if", "remove_if",
                     "std::unique", "unique", "empty", "std::empty"] and
        (not parent.isUsed)
    }
}
```

### 用例 `testcases/28.6.4.cpp`

---

## 本章 CWE 覆盖

- CWE-252（Unchecked Return Value）
- CWE-480（Use of Incorrect Operator）
- CWE-758（UB / 规范违反）
