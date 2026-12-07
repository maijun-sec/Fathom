# Section 4.18 — Exception Handling

> 源规范：MISRA-CPP-2023.pdf, p.170-180
> 条款数：8 Rule
> 主要检查类型：style

---

## Rule 18.1.1 — An exception object shall not have pointer type

- **Category**: Required | **CWE**: CWE-460

### DSL 实现
```properties
style MisraCpp_18_1_1 {
    description = "MISRA Rule 18.1.1: thrown object shall not be pointer"
    severity    = HIGH
    message     = "MISRA Rule 18.1.1 throw of pointer at {file}:{line}"
    cwe         = "CWE-460"
    nodeType    = IASTThrowExpression
    match {
        expression.type matches ".*\\*.*"
    }
}
```

### 用例 `testcases/18.1.1.cpp`

---

## Rule 18.1.2 — An empty throw shall only occur within the compound-statement of a catch handler

- **Category**: Required | **CWE**: CWE-480

### DSL 实现
```properties
style MisraCpp_18_1_2 {
    description = "MISRA Rule 18.1.2: empty throw only in catch handler"
    severity    = HIGH
    message     = "MISRA Rule 18.1.2 rethrow outside catch at {file}:{line}"
    cwe         = "CWE-480"
    nodeType    = IASTThrowExpression
    match {
        expression == null and
        (not ancestor.kind == "CatchHandler")
    }
}
```

### 用例 `testcases/18.1.2.cpp`

---

## Rule 18.3.1 — There should be at least one exception handler to catch all otherwise unhandled exceptions

- **Category**: Advisory | **CWE**: CWE-396

### DSL 实现
```properties
style MisraCpp_18_3_1 {
    description = "MISRA Rule 18.3.1: at least one catch-all"
    severity    = LOW
    message     = "MISRA Rule 18.3.1 no catch-all at {file}:{line}"
    cwe         = "CWE-396"
    nodeType    = IASTTryBlockStatement
    match {
        handlers.last.type != "..." and
        (not handlers.any { type matches "std::exception" })
    }
}
```

### 用例 `testcases/18.3.1.cpp`

---

## Rule 18.3.2 — An exception of class type shall be caught by const reference or reference

- **Category**: Required | **CWE**: CWE-396

### DSL 实现
```properties
style MisraCpp_18_3_2 {
    description = "MISRA Rule 18.3.2: catch class by const& or &"
    severity    = HIGH
    message     = "MISRA Rule 18.3.2 catch {type} by value at {file}:{line}"
    cwe         = "CWE-396"
    nodeType    = IASTCatchHandler
    match {
        (not parameter.type matches ".*&.*") or
        (not parameter.type matches ".*const.*&.*")
    }
}
```

### 用例 `testcases/18.3.2.cpp`

---

## Rule 18.3.3 — Handlers for a function-try-block of a constructor or destructor shall not refer to non-static members from their class or its bases

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_18_3_3 {
    description = "MISRA Rule 18.3.3: ctor/dtor function-try handler no member access"
    severity    = HIGH
    message     = "MISRA Rule 18.3.3 handler accesses member at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTCatchHandler
    match {
        ancestor.kind in ["Constructor", "Destructor"] and
        body refersToMember
    }
}
```

### 用例 `testcases/18.3.3.cpp`

---

## Rule 18.4.1 — Exception-unfriendly functions shall be noexcept

- **Category**: Required | **CWE**: CWE-248

### DSL 实现
```properties
style MisraCpp_18_4_1 {
    description = "MISRA Rule 18.4.1: no-throw functions shall be noexcept"
    severity    = MEDIUM
    message     = "MISRA Rule 18.4.1 {function} should be noexcept at {file}:{line}"
    cwe         = "CWE-248"
    nodeType    = IASTFunctionDefinition
    match {
        (rawSignature matches ".*swap.*|.*hash.*|.*destructor.*") and
        (not rawSignature matches ".*\\bnoexcept\\b.*")
    }
}
```

### 用例 `testcases/18.4.1.cpp`

---

## Rule 18.5.1 — A noexcept function should not attempt to propagate an exception

- **Category**: Advisory | **CWE**: CWE-248

### DSL 实现
```properties
style MisraCpp_18_5_1 {
    description = "MISRA Rule 18.5.1: noexcept function shall not throw"
    severity    = MEDIUM
    message     = "MISRA Rule 18.5.1 noexcept {function} throws at {file}:{line}"
    cwe         = "CWE-248"
    nodeType    = IASTThrowExpression
    match {
        ancestor.isNoexcept == true
    }
}
```

### 用例 `testcases/18.5.1.cpp`

---

## Rule 18.5.2 — Program-terminating functions should not be used

- **Category**: Advisory | **CWE**: CWE-480

### DSL 实现
```properties
family misra.terminating-functions {
    abort, exit, terminate, _Exit, quick_exit
}

style MisraCpp_18_5_2 {
    description = "MISRA Rule 18.5.2: program-terminating functions discouraged"
    severity    = MEDIUM
    message     = "MISRA Rule 18.5.2 use of {function} at {file}:{line}"
    cwe         = "CWE-480"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.terminating-functions]
    }
}
```

### 用例 `testcases/18.5.2.cpp`

---

## 本章 CWE 覆盖

- CWE-248（Uncaught Exception）
- CWE-396（Catch of Generic Exception）
- CWE-460（Improper Check on Exceptional Condition）
- CWE-480（Use of Incorrect Operator）
- CWE-1079（Parent Class without Virtual Destructor）
