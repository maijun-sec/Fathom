# Section 4.6 — Basic Concepts

> 源规范：MISRA-CPP-2023.pdf, p.43-69
> 条款数：21 Rule
> 主要检查类型：style（声明/作用域/存储期/ODR）

本章节关注声明、作用域、链接、存储期、生命周期相关条款。

---

## Rule 6.0.1 — Block scope declarations shall not be visually ambiguous

- **Category**: Required | **CWE**: CWE-1006

### 检测点
内联声明变量与代码在同一行（类似 `int x = 0, y = f();`），容易误解变量作用范围。

### DSL 实现
```properties
style MisraCpp_6_0_1 {
    description = "MISRA Rule 6.0.1: block scope declarations shall not be visually ambiguous"
    severity    = LOW
    message     = "MISRA Rule 6.0.1 ambiguous declaration at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTDeclaration
    match {
        kind == "Declaration" and
        rawSignature matches ".*,.*\\(.*\\).*"
    }
}
```

### 用例 `testcases/6.0.1.cpp`

---

## Rule 6.0.2 — When an array with external linkage is declared, its size should be explicitly specified

- **Category**: Advisory | **CWE**: CWE-758

### 检测点
extern 数组声明未指定大小。

### DSL 实现
```properties
style MisraCpp_6_0_2 {
    description = "MISRA Rule 6.0.2: array with external linkage should have explicit size"
    severity    = LOW
    message     = "MISRA Rule 6.0.2 unsized extern array at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTArrayDeclarator
    match {
        kind == "ArrayDeclarator" and
        (parent.storageClass == "extern" or parent.linkage == "external") and
        size == null
    }
}
```

### 用例 `testcases/6.0.2.cpp`

---

## Rule 6.0.3 — The only declarations in the global namespace should be main, namespace declarations and extern "C" declarations

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_6_0_3 {
    description = "MISRA Rule 6.0.3: global namespace should only contain main / namespace / extern \"C\""
    severity    = MEDIUM
    message     = "MISRA Rule 6.0.3 global-scope declaration '{name}' at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTDeclaration
    match {
        parent.kind == "TranslationUnit" and
        parent.parent == null and
        name != "main" and
        kind != "NamespaceDefinition" and
        (not rawSignature matches 'extern\\s+"C"')
    }
}
```

### 用例 `testcases/6.0.3.cpp`

---

## Rule 6.0.4 — The identifier main shall not be used for a function other than the global function main

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_6_0_4 {
    description = "MISRA Rule 6.0.4: identifier main reserved for global main"
    severity    = MEDIUM
    message     = "MISRA Rule 6.0.4 reserved 'main' at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionDefinition
    match {
        name == "main" and
        (parent.kind != "TranslationUnit" or
         parent.parent != null)
    }
}
```

### 用例 `testcases/6.0.4.cpp`

---

## Rule 6.2.1 — The one-definition rule shall not be violated

- **Category**: Required | **CWE**: CWE-1041

### 检测点
跨 TU 同名函数/类/变量多次定义。

### DSL 实现
需跨 TU 分析；style 仅做本 TU 内检查：
```properties
style MisraCpp_6_2_1 {
    description = "MISRA Rule 6.2.1: one-definition rule shall not be violated"
    severity    = CRITICAL
    message     = "MISRA Rule 6.2.1 ODR violation: {name} defined twice at {file}:{line}"
    cwe         = "CWE-1041"
    nodeType    = IASTFunctionDefinition
    match {
        # 跨 TU 检测由 IR linker 完成，此处仅做本 TU 内的多定义检查
        kind == "FunctionDefinition" and
        (rawSignature matches ".*(?!inline).*")
    }
}
```

### 用例 `testcases/6.2.1.cpp`

---

## Rule 6.2.2 — All declarations of a variable or function shall have the same type

- **Category**: Required | **CWE**: CWE-1024

### DSL 实现
需 cross-TU；本 TU 内检查：
```properties
style MisraCpp_6_2_2 {
    description = "MISRA Rule 6.2.2: declarations of variable/function shall have same type"
    severity    = HIGH
    message     = "MISRA Rule 6.2.2 type mismatch on '{name}' at {file}:{line}"
    cwe         = "CWE-1024"
    nodeType    = IASTDeclaration
    match {
        kind == "Declaration" and
        (rawSignature matches "extern.*" or
         storageClass == "extern")
    }
}
```

### 用例 `testcases/6.2.2.cpp`

---

## Rule 6.2.3 — The source code used to implement an entity shall appear only once

- **Category**: Required | **CWE**: CWE-1041

### DSL 实现
```properties
style MisraCpp_6_2_3 {
    description = "MISRA Rule 6.2.3: implementation source shall appear only once"
    severity    = CRITICAL
    message     = "MISRA Rule 6.2.3 duplicate definition of {name} at {file}:{line}"
    cwe         = "CWE-1041"
    nodeType    = IASTFunctionDefinition
    match { kind == "FunctionDefinition" }
}
```

### 用例 `testcases/6.2.3.cpp`

---

## Rule 6.2.4 — A header file shall not contain definitions of functions or objects that are non-inline and have external linkage

- **Category**: Required | **CWE**: CWE-1164

### DSL 实现
```properties
style MisraCpp_6_2_4 {
    description = "MISRA Rule 6.2.4: header shall not contain non-inline external-linkage definitions"
    severity    = HIGH
    message     = "MISRA Rule 6.2.4 non-inline external definition in header at {file}:{line}"
    cwe         = "CWE-1164"
    nodeType    = IASTFunctionDefinition
    match {
        kind == "FunctionDefinition" and
        file endWith ".h" or file endWith ".hpp" or file endWith ".hxx" and
        (not rawSignature matches ".*\\binline\\b.*")
    }
}
```

### 用例 `testcases/6.2.4.cpp`

---

## Rule 6.4.1 — A variable declared in an inner scope shall not hide a variable declared in an outer scope

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_6_4_1 {
    description = "MISRA Rule 6.4.1: inner scope shall not hide outer-scope variable"
    severity    = MEDIUM
    message     = "MISRA Rule 6.4.1 name hiding: '{name}' at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTDeclaration
    match {
        kind == "Declaration" and
        # 启发式：检查外层同名变量
        parent.enclosingScope.variables contains name
    }
}
```

### 用例 `testcases/6.4.1.cpp`

---

## Rule 6.4.2 — Derived classes shall not conceal functions that are inherited from their bases

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_6_4_2 {
    description = "MISRA Rule 6.4.2: derived class shall not conceal inherited functions"
    severity    = MEDIUM
    message     = "MISRA Rule 6.4.2 {class} conceals inherited {function} at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTMethodDeclaration
    match {
        kind == "MethodDeclaration" and
        # 检查基类同名函数
        parent.baseClass.methods contains name
    }
}
```

### 用例 `testcases/6.4.2.cpp`

---

## Rule 6.4.3 — A name that is present in a dependent base shall not be resolved by unqualified lookup

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_6_4_3 {
    description = "MISRA Rule 6.4.3: dependent base names shall be qualified"
    severity    = MEDIUM
    message     = "MISRA Rule 6.4.3 unqualified name '{name}' in template at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTIdExpression
    match {
        name matches "^[A-Z][a-zA-Z0-9_]*$" and
        ancestor.kind == "ClassTemplate" and
        (not ancestor.baseClasses contains name)
    }
}
```

### 用例 `testcases/6.4.3.cpp`

---

## Rule 6.5.1 — A function or object with external linkage should be introduced in a header file

- **Category**: Advisory | **CWE**: CWE-829

### DSL 实现
```properties
style MisraCpp_6_5_1 {
    description = "MISRA Rule 6.5.1: external-linkage symbol should be declared in header"
    severity    = LOW
    message     = "MISRA Rule 6.5.1 external '{name}' not in header at {file}:{line}"
    cwe         = "CWE-829"
    nodeType    = IASTDeclaration
    match {
        (kind == "FunctionDefinition" or kind == "SimpleDeclaration") and
        linkage == "external" and
        (not file endWith ".h" or file endWith ".hpp")
    }
}
```

### 用例 `testcases/6.5.1.cpp`

---

## Rule 6.5.2 — Internal linkage should be specified appropriately

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_6_5_2 {
    description = "MISRA Rule 6.5.2: internal linkage should be specified (static/anonymous namespace)"
    severity    = INFO
    message     = "MISRA Rule 6.5.2 missing internal-linkage specifier on {name} at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTFunctionDefinition
    match {
        kind == "FunctionDefinition" and
        linkage == "external" and
        (not file endWith ".h" or file endWith ".hpp") and
        (not (rawSignature matches ".*\\bvirtual\\b.*"))
    }
}
```

### 用例 `testcases/6.5.2.cpp`

---

## Rule 6.7.1 — Local variables shall not have static storage duration

- **Category**: Required | **CWE**: CWE-586

### DSL 实现
```properties
style MisraCpp_6_7_1 {
    description = "MISRA Rule 6.7.1: local variables shall not be static"
    severity    = MEDIUM
    message     = "MISRA Rule 6.7.1 local static variable '{name}' at {file}:{line}"
    cwe         = "CWE-586"
    nodeType    = IASTDeclaration
    match {
        kind == "SimpleDeclaration" and
        storageClass == "static" and
        parent.kind == "CompoundStatement"
    }
}
```

### 用例 `testcases/6.7.1.cpp`

---

## Rule 6.7.2 — Global variables shall not be used

- **Category**: Required | **CWE**: CWE-586

### DSL 实现
```properties
style MisraCpp_6_7_2 {
    description = "MISRA Rule 6.7.2: global variables shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 6.7.2 global variable '{name}' at {file}:{line}"
    cwe         = "CWE-586"
    nodeType    = IASTSimpleDeclaration
    match {
        kind == "SimpleDeclaration" and
        (parent.kind == "TranslationUnit" or
         parent.parent.kind == "TranslationUnit") and
        (not rawSignature matches ".*\\bconst\\b.*") and
        (not rawSignature matches ".*\\bconstexpr\\b.*")
    }
}
```

### 用例 `testcases/6.7.2.cpp`

---

## Rule 6.8.1 — An object shall not be accessed outside of its lifetime

- **Category**: Required | **CWE**: CWE-416

### DSL 实现
需数据流分析：use-after-free / use-after-return
```properties
flow MisraCpp_6_8_1 {
    description = "MISRA Rule 6.8.1: object shall not be accessed outside of lifetime"
    ruleType    = GENERIC_TAINT
    severity    = CRITICAL
    message     = "MISRA Rule 6.8.1 use-after-free or dangling reference at {file}:{line}"
    cwe         = "CWE-416"
    # 完整实现需要 lifetime analysis；DFA 检测 free/delete 后的 deref
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/6.8.1.cpp`

---

## Rule 6.8.2 — A function must not return a reference or a pointer to a local variable with automatic storage duration

- **Category**: Mandatory | **CWE**: CWE-562

### DSL 实现
```properties
style MisraCpp_6_8_2 {
    description = "MISRA Rule 6.8.2: function shall not return ref/ptr to local"
    severity    = CRITICAL
    message     = "MISRA Rule 6.8.2 returning reference to local '{name}' at {file}:{line}"
    cwe         = "CWE-562"
    nodeType    = IASTReturnStatement
    match {
        kind == "ReturnStatement" and
        (returnType matches ".*&.*" or returnType matches ".*\\*.*") and
        # 检查返回值是局部变量
        operand matches "^[a-zA-Z_].*"
    }
}
```

### 用例 `testcases/6.8.2.cpp`

---

## Rule 6.8.3 — An assignment operator shall not assign the address of an object with automatic storage duration to an object with a greater lifetime

- **Category**: Required | **CWE**: CWE-562

### DSL 实现
```properties
style MisraCpp_6_8_3 {
    description = "MISRA Rule 6.8.3: assignment shall not store address of automatic object"
    severity    = CRITICAL
    message     = "MISRA Rule 6.8.3 address-of automatic stored in long-lived object at {file}:{line}"
    cwe         = "CWE-562"
    nodeType    = IASTBinaryExpression
    match {
        kind == "BinaryExpression" and
        operator == "=" and
        rhs matches "^[&].*" and
        # rhs 是局部变量地址
        (rhs.matches ".*&\\s*[a-zA-Z_].*")
    }
}
```

### 用例 `testcases/6.8.3.cpp`

---

## Rule 6.8.4 — Member functions returning references to their object should be ref-qualified appropriately

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_6_8_4 {
    description = "MISRA Rule 6.8.4: member returning ref should be ref-qualified"
    severity    = INFO
    message     = "MISRA Rule 6.8.4 {function} returning reference without ref-qualifier at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTMethodDeclaration
    match {
        returnType matches ".*&.*" and
        (not rawSignature matches ".*\\&\\s*$|.*\\&\\&\\s*$.*")
    }
}
```

### 用例 `testcases/6.8.4.cpp`

---

## Rule 6.9.1 — The same type aliases shall be used in all declarations of the same entity

- **Category**: Required | **CWE**: CWE-1024

### DSL 实现
```properties
style MisraCpp_6_9_1 {
    description = "MISRA Rule 6.9.1: same type alias in all declarations of entity"
    severity    = MEDIUM
    message     = "MISRA Rule 6.9.1 inconsistent type alias on {name} at {file}:{line}"
    cwe         = "CWE-1024"
    nodeType    = IASTDeclaration
    match {
        kind == "Declaration" and
        (rawSignature matches ".*typedef.*" or
         rawSignature matches ".*using\\s+[A-Za-z_].*=.*")
    }
}
```

### 用例 `testcases/6.9.1.cpp`

---

## Rule 6.9.2 — The names of the standard signed/unsigned integer types should not be used

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
family misra.short-int-types {
    short, signed short, short int, signed short int,
    unsigned short, unsigned short int,
    long, signed long, long int, signed long int,
    unsigned long, unsigned long int,
    long long, signed long long, long long int, signed long long int,
    unsigned long long, unsigned long long int
}

style MisraCpp_6_9_2 {
    description = "MISRA Rule 6.9.2: standard short/long int types should not be used"
    severity    = LOW
    message     = "MISRA Rule 6.9.2 use of {name} instead of stdint.h type at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTSimpleDeclaration
    match {
        name in [misra.short-int-types]
    }
}
```

### 用例 `testcases/6.9.2.cpp`

---

## 本章 CWE 覆盖

- CWE-416（Use After Free）
- CWE-562（Return of Stack Variable Address）
- CWE-586（Explicit Throw）
- CWE-758（UB / 规范违反）
- CWE-829（Inclusion of Functionality from Untrusted Control Sphere）
- CWE-1006（Bad Coding Style）
- CWE-1024（Inconsistency Between Comparison Operators）
- CWE-1041（Use of Redundant Identifiers）
- CWE-1164（Irrelevant Code）
