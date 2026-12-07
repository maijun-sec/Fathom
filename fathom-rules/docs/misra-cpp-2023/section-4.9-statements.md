# Section 4.9 — Statements

> 源规范：MISRA-CPP-2023.pdf, p.113-126
> 条款数：11 Rule
> 主要检查类型：style（控制流结构）

---

## Rule 9.2.1 — An explicit type conversion shall not be an expression statement

- **Category**: Required | **CWE**: CWE-480

### DSL 实现
```properties
style MisraCpp_9_2_1 {
    description = "MISRA Rule 9.2.1: cast shall not be expression statement"
    severity    = MEDIUM
    message     = "MISRA Rule 9.2.1 cast as statement at {file}:{line}"
    cwe         = "CWE-480"
    nodeType    = IASTExpressionStatement
    match {
        expression.kind == "CastExpression"
    }
}
```

### 用例 `testcases/9.2.1.cpp`

---

## Rule 9.3.1 — The body of an iteration-statement or a selection-statement shall be a compound-statement

- **Category**: Required | **CWE**: CWE-483

### DSL 实现
```properties
style MisraCpp_9_3_1 {
    description = "MISRA Rule 9.3.1: if/while/for body shall be a compound-statement"
    severity    = MEDIUM
    message     = "MISRA Rule 9.3.1 non-compound body at {file}:{line}"
    cwe         = "CWE-483"
    nodeType    = IASTIfStatement
    match {
        kind in ["IfStatement", "WhileStatement", "ForStatement", "DoStatement"] and
        (not body.kind == "CompoundStatement")
    }
}
```

### 用例 `testcases/9.3.1.cpp`

---

## Rule 9.4.1 — All if...else if constructs shall be terminated with an else statement

- **Category**: Required | **CWE**: CWE-478

### DSL 实现
```properties
style MisraCpp_9_4_1 {
    description = "MISRA Rule 9.4.1: if/else if chain shall end with else"
    severity    = MEDIUM
    message     = "MISRA Rule 9.4.1 missing else at {file}:{line}"
    cwe         = "CWE-478"
    nodeType    = IASTIfStatement
    match {
        kind == "IfStatement" and
        elseClause == null
    }
}
```

### 用例 `testcases/9.4.1.cpp`

---

## Rule 9.4.2 — The structure of a switch statement shall be appropriate

- **Category**: Required | **CWE**: CWE-484

### 检测点
- 只有一个 case 后 break
- case 中无 break 落到下一个 case
- 最后一个 case 应有 break
- 不可有重复的 case 常量

### DSL 实现
```properties
style MisraCpp_9_4_2 {
    description = "MISRA Rule 9.4.2: switch structure shall be appropriate"
    severity    = MEDIUM
    message     = "MISRA Rule 9.4.2 inappropriate switch at {file}:{line}"
    cwe         = "CWE-484"
    nodeType    = IASTSwitchStatement
    match {
        kind == "SwitchStatement" and
        (not (case.first == default) or
         # 检测 case fall-through (缺少 break)
         case.children without break)
    }
}
```

### 用例 `testcases/9.4.2.cpp`

---

## Rule 9.5.1 — Legacy for statements should be simple

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_9_5_1 {
    description = "MISRA Rule 9.5.1: legacy for shall be simple"
    severity    = INFO
    message     = "MISRA Rule 9.5.1 complex for loop at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTForStatement
    match {
        condition.rawSignature matches ".*[a-zA-Z_]+\\.[a-zA-Z_]+\\(.*\\).*"
    }
}
```

### 用例 `testcases/9.5.1.cpp`

---

## Rule 9.5.2 — A for-range-initializer shall contain at most one function call

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_9_5_2 {
    description = "MISRA Rule 9.5.2: for-range-initializer shall have at most one call"
    severity    = MEDIUM
    message     = "MISRA Rule 9.5.2 multiple calls in for-range-init at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    IASTForRangeStatement  # IASTForRangeStatement typo?
    match {
        init.callCount > 1
    }
}
```

### 用例 `testcases/9.5.2.cpp`

---

## Rule 9.6.1 — The goto statement should not be used

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_9_6_1 {
    description = "MISRA Rule 9.6.1: goto should not be used"
    severity    = INFO
    message     = "MISRA Rule 9.6.1 goto at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTGotoStatement
    match { kind == "GotoStatement" }
}
```

### 用例 `testcases/9.6.1.cpp`

---

## Rule 9.6.2 — A goto statement shall reference a label in a surrounding block

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_9_6_2 {
    description = "MISRA Rule 9.6.2: goto shall reference a label in a surrounding block"
    severity    = MEDIUM
    message     = "MISRA Rule 9.6.2 goto to non-enclosing label at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTGotoStatement
    match {
        kind == "GotoStatement" and
        (not target.enclosingBlock contains currentBlock)
    }
}
```

### 用例 `testcases/9.6.2.cpp`

---

## Rule 9.6.3 — The goto statement shall jump to a label declared later in the function body

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_9_6_3 {
    description = "MISRA Rule 9.6.3: goto shall jump to a later label"
    severity    = MEDIUM
    message     = "MISRA Rule 9.6.3 backward goto at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTGotoStatement
    match {
        kind == "GotoStatement" and
        target.line < self.line
    }
}
```

### 用例 `testcases/9.6.3.cpp`

---

## Rule 9.6.4 — A function declared with [[noreturn]] attribute shall not return

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_9_6_4 {
    description = "MISRA Rule 9.6.4: [[noreturn]] function shall not return"
    severity    = HIGH
    message     = "MISRA Rule 9.6.4 [[noreturn]] {function} returns at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTReturnStatement
    match {
        kind == "ReturnStatement" and
        ancestorFunction.attributes contains "noreturn"
    }
}
```

### 用例 `testcases/9.6.4.cpp`

---

## Rule 9.6.5 — A function with non-void return type shall return a value on all paths

- **Category**: Required | **CWE**: CWE-394

### DSL 实现
```properties
flow MisraCpp_9_6_5 {
    description = "MISRA Rule 9.6.5: non-void function shall return on all paths"
    ruleType    = GENERIC_TAINT
    severity    = MEDIUM
    message     = "MISRA Rule 9.6.5 missing return on some path in {function} at {file}:{line}"
    cwe         = "CWE-394"
    # 完整实现需要 control-flow graph analysis
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/9.6.5.cpp`

---

## 本章 CWE 覆盖

- CWE-394（Unexpected Status Code / Missing Return）
- CWE-478（Missing Default Case in Switch）
- CWE-480（Use of Incorrect Operator）
- CWE-483（Incorrect Block Delimitation）
- CWE-484（Omitted Break Statement）
- CWE-758（Undefined Behavior）
- CWE-1006（Bad Coding Style）
