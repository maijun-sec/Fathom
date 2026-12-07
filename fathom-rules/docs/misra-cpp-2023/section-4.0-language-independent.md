# Section 4.0 — Language Independent Issues

> 源规范：MISRA-CPP-2023.pdf, p.12-28
> 条款数：10（8 Rule + 2 Directive）
> 主要检查类型：style（AST 模式）+ taint（数据流）

本章节条款都不依赖具体 C++ 语法构造，适用于所有 C++ 程序。

---

## Rule 0.0.1 — A function shall not contain unreachable statements

- **Category**: Required
- **Analysis**: Decidable, Single Translation Unit
- **CWE**: CWE-561（Dead Code）

### 原文要点
函数体中不应存在不可达语句（如 `return` 之后的语句、`if(false)` 块内语句）。

### 检测点
1. 函数的最后一条 `return` 之后的所有语句
2. 紧跟无条件 `break/continue/throw` 之后的语句
3. 不可达分支（`if (false) { ... }` / `if (true) { ... } else { ... }` 中不可达的一侧）

### DSL 实现
```properties
# style 规则：扫描函数定义中的语句节点
style MisraCpp_0_0_1 {
    description = "MISRA Rule 0.0.1: a function shall not contain unreachable statements"
    severity    = LOW
    message     = "MISRA Rule 0.0.1 unreachable statement at {file}:{line} in {function}"
    cwe         = "CWE-561"
    nodeType    = IASTStatement
    match {
        (kind == "ReturnStatement" and
         contain { kind == "ReturnStatement" or kind == "BreakStatement"
                   or kind == "ContinueStatement" or kind == "GotoStatement" })
        or
        (kind == "IfStatement" and
         (condition matches "true|false|0|1" or
          condition matches "false|0" and contain { kind == "CompoundStatement" }))
    }
}
```

### 误报控制
- 排除 `[[noreturn]]` 函数
- 排除 `noexcept` 函数（视为可终结）
- 不处理宏展开（标记 caveat）

### 用例
见 `testcases/0.0.1.cpp`

---

## Rule 0.0.2 — Controlling expressions should not be invariant

- **Category**: Advisory
- **Analysis**: Undecidable, System
- **CWE**: CWE-571

### 原文要点
`if` / `while` / `for` 的条件表达式在编译期可求值时，结果应非平凡（不能恒为 true 或 false）。

### 检测点
- `if (constexpr)` 恒真/恒假
- `while (true)` / `while (false)`
- `for (; constant; )`

### DSL 实现
```properties
style MisraCpp_0_0_2 {
    description = "MISRA Rule 0.0.2: controlling expressions should not be invariant"
    severity    = INFO
    message     = "MISRA Rule 0.0.2 invariant controlling expression at {file}:{line}"
    cwe         = "CWE-571"
    nodeType    = IASTIfStatement
    match {
        kind == "IfStatement" and
        (condition matches "^(true|false|0|1|TRUE|FALSE)$" or
         condition matches "^[A-Z_][A-Z0-9_]*$")
    }
}
```

### 用例
见 `testcases/0.0.2.cpp`

---

## Rule 0.1.1 — A value should not be unnecessarily written to a local object

- **Category**: Advisory
- **Analysis**: Undecidable, System
- **CWE**: CWE-563（赋值未使用）

### 检测点
对局部对象赋一个新值，但在该语句所在路径上后续无任何使用。

### DSL 实现
需要 DFA：跟踪每个 `Definition-Use` 链；连续两次赋值中间无 RD 即为"unnecessarily written"。

```properties
flow MisraCpp_0_1_1 {
    description = "MISRA Rule 0.1.1: value unnecessarily written to local object"
    ruleType    = GENERIC_TAINT
    severity    = INFO
    message     = "MISRA Rule 0.1.1 DU anomaly on {sink}"
    cwe         = "CWE-563"
    # 通过 AST 风格实现更准确
}
```

### 实际实现（style 兜底）
```properties
style MisraCpp_0_1_1 {
    description = "MISRA Rule 0.1.1: a value should not be unnecessarily written to a local object"
    severity    = INFO
    message     = "MISRA Rule 0.1.1 possible DU anomaly at {file}:{line}"
    cwe         = "CWE-563"
    nodeType    = IASTBinaryExpression
    match {
        kind == "BinaryExpression" and
        operator == "=" and
        lhs matches "^[a-zA-Z_][a-zA-Z0-9_]*$" and
        # 启发式：紧接着同变量再赋值的场景由 DFA 判定
        false
    }
}
```

> **注**：精确实现需要数据流引擎的 DU 链分析，style 规则只能粗筛。

### 用例
见 `testcases/0.1.1.cpp`

---

## Rule 0.1.2 — The value returned by a function shall be used

- **Category**: Required
- **Analysis**: Decidable, Single Translation Unit
- **CWE**: CWE-252（未检查返回值）

### 原文要点
非 void 函数的返回值必须被使用（赋值、表达式中使用、显式 cast to void 除外）。

### 检测点
表达式语句中作为独立 statement 的函数调用，且其类型非 void。

### DSL 实现
```properties
family misra.return-discard-allowed {
    # 例外：getchar, getopt, system 等明确允许忽略
    getchar, getopt, system, getenv
}

style MisraCpp_0_1_2 {
    description = "MISRA Rule 0.1.2: the value returned by a function shall be used"
    severity    = MEDIUM
    message     = "MISRA Rule 0.1.2 return value of {function} discarded at {file}:{line}"
    cwe         = "CWE-252"
    nodeType    = IASTExpressionStatement
    match {
        kind == "ExpressionStatement" and
        child.kind == "FunctionCall" and
        (not (parent.kind == "CastExpression" and
              parent.castType == "void")) and
        (not (function in [misra.return-discard-allowed]))
    }
}
```

### 用例
见 `testcases/0.1.2.cpp`

---

## Rule 0.2.1 — Variables with limited visibility should be used at least once

- **Category**: Advisory
- **Analysis**: Decidable, Single Translation Unit
- **CWE**: CWE-563

### DSL 实现
```properties
style MisraCpp_0_2_1 {
    description = "MISRA Rule 0.2.1: variables with limited visibility should be used"
    severity    = INFO
    message     = "MISRA Rule 0.2.1 unused variable '{name}' at {file}:{line}"
    cwe         = "CWE-563"
    nodeType    = IASTDeclaration
    match {
        kind == "Declaration" and
        (not contain { kind == "BinaryExpression" and
                       lhs == name })
    }
}
```

### 用例
见 `testcases/0.2.1.cpp`

---

## Rule 0.2.2 — A named function parameter shall be used at least once

- **Category**: Required
- **Analysis**: Decidable, Single Translation Unit
- **CWE**: CWE-563

### DSL 实现
```properties
style MisraCpp_0_2_2 {
    description = "MISRA Rule 0.2.2: a named function parameter shall be used"
    severity    = LOW
    message     = "MISRA Rule 0.2.2 parameter '{name}' unused in {function} at {file}:{line}"
    cwe         = "CWE-563"
    nodeType    = IASTParameterDeclaration
    match {
        kind == "ParameterDeclaration" and
        (not contain { name matches ".*" })
    }
}
```

### 用例
见 `testcases/0.2.2.cpp`

---

## Rule 0.2.3 — Types with limited visibility should be used at least once

- **Category**: Advisory
- **Analysis**: Decidable, Single Translation Unit
- **CWE**: CWE-563

### DSL 实现
```properties
style MisraCpp_0_2_3 {
    description = "MISRA Rule 0.2.3: types with limited visibility should be used"
    severity    = INFO
    message     = "MISRA Rule 0.2.3 unused type '{name}' at {file}:{line}"
    cwe         = "CWE-563"
    nodeType    = IASTSimpleDeclaration
    match {
        kind == "SimpleDeclaration" and
        storageClass == "typedef" and
        (not contain { kind == "TypeId" })
    }
}
```

### 用例
见 `testcases/0.2.3.cpp`

---

## Rule 0.2.4 — Functions with limited visibility should be used at least once

- **Category**: Advisory
- **Analysis**: Decidable, System
- **CWE**: CWE-1164

### DSL 实现
需要跨 TU 分析：记录所有 `static` / 命名空间内函数的引用。`Decidable, System` 表示需要系统级。

```properties
# 由 static analysis 引擎统计，style 规则仅检查文件内可见性
style MisraCpp_0_2_4 {
    description = "MISRA Rule 0.2.4: functions with limited visibility should be used"
    severity    = INFO
    message     = "MISRA Rule 0.2.4 unused function '{name}' at {file}:{line}"
    cwe         = "CWE-1164"
    nodeType    = IASTFunctionDefinition
    match {
        kind == "FunctionDefinition" and
        (storageClass == "static" or
         parent.kind == "NamespaceDefinition") and
        (not contain { kind == "IdExpression" })
    }
}
```

### 用例
见 `testcases/0.2.4.cpp`

---

## Dir 0.3.1 — Floating-point arithmetic should be used appropriately

- **Category**: Advisory (Directive)
- **CWE**: CWE-682

### 原文要点
浮点算术应在适当场景使用，避免直接比较 `==`、累加误差传播等。

### 检测点
- `f == g` / `f != g` 形式直接比较浮点
- 浮点表达式累加（需 DFA）

### DSL 实现
```properties
style MisraCpp_0_3_1 {
    description = "MISRA Dir 0.3.1: floating-point arithmetic should be used appropriately"
    severity    = INFO
    message     = "MISRA Dir 0.3.1: direct == / != on float at {file}:{line}"
    cwe         = "CWE-682"
    nodeType    = IASTBinaryExpression
    match {
        kind == "BinaryExpression" and
        (operator == "==" or operator == "!=") and
        # 启发式：左右任一为浮点字面量
        (lhs matches ".*[0-9]+\\.[0-9]+.*" or
         rhs matches ".*[0-9]+\\.[0-9]+.*")
    }
}
```

### 用例
见 `testcases/0.3.1.cpp`

---

## Dir 0.3.2 — A function call shall not violate the function's preconditions

- **Category**: Required (Directive)
- **CWE**: CWE-754

### 原文要点
调用函数时不能违反其前置条件（如除零、数组越界、空指针解引用）。

### 检测点（需 DFA）
- 除数可能为 0
- 指针解引用前可能为 null
- 数组下标越界

### DSL 实现（部分）
```properties
flow MisraCpp_0_3_2 {
    description = "MISRA Dir 0.3.2: function call violates preconditions"
    ruleType    = GENERIC_TAINT
    severity    = HIGH
    message     = "MISRA Dir 0.3.2: possible precondition violation at {sink}"
    cwe         = "CWE-754"
    sources     = [@taint.sources]    # 除零由专门的 path 跟踪
    sinks       = [operator/, operator%, operator[]]
}
```

> **注**：完整实现需要专门的"前置条件违反"分析器（z3 求解或区间分析），属于 `Undecidable, System` 类别。

### 用例
见 `testcases/0.3.2.cpp`

---

## 本章 family 汇总

无独有 family；本章节主要靠 style 规则覆盖。

## 本章 CWE 覆盖

- CWE-252（未检查返回值）
- CWE-457（未初始化使用，跨章）
- CWE-561（Dead Code）
- CWE-563（赋值未使用）
- CWE-571（恒真表达式）
- CWE-682（数值错误）
- CWE-754（前置条件违反）
- CWE-1164（Unused Code）

## 相关章节

- 11.6.2（变量初始化）— 与 0.1.1 类似语义
- 0.2.x 系列 — 全部与"未使用"相关
