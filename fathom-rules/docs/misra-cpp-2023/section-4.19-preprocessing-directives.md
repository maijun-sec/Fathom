# Section 4.19 — Preprocessing Directives

> 源规范：MISRA-CPP-2023.pdf, p.181-193
> 条款数：16 Rule
> 主要检查类型：style（预处理指令形式）

---

## Rule 19.0.1 — A line whose first token is # shall be a valid preprocessing directive

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_19_0_1 {
    description = "MISRA Rule 19.0.1: first-#-token shall be a valid directive"
    severity    = MEDIUM
    message     = "MISRA Rule 19.0.1 invalid preprocessing directive at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTPreprocessorDirective
    match {
        directive matches "^[#].*[^a-zA-Z0-9_/<>\"# \\t].*"
    }
}
```

### 用例 `testcases/19.0.1.cpp`

---

## Rule 19.0.2 — Function-like macros shall not be defined

- **Category**: Required | **CWE**: CWE-1004

### DSL 实现
```properties
style MisraCpp_19_0_2 {
    description = "MISRA Rule 19.0.2: function-like macro"
    severity    = HIGH
    message     = "MISRA Rule 19.0.2 function-like macro '{name}' at {file}:{line}"
    cwe         = "CWE-1004"
    nodeType    = IASTPreprocessorMacroDefinition
    match {
        parameterList != null
    }
}
```

### 用例 `testcases/19.0.2.cpp`

---

## Rule 19.0.3 — #include directives should only be preceded by preprocessor directives or comments

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_0_3 {
    description = "MISRA Rule 19.0.3: #include should be preceded by preprocessor/comments"
    severity    = INFO
    message     = "MISRA Rule 19.0.3 #include preceded by code at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorIncludeDirective
    match {
        (not previousSibling.kind in ["Comment", "PreprocessorDirective"]) and
        previousSibling != null
    }
}
```

### 用例 `testcases/19.0.3.cpp`

---

## Rule 19.0.4 — #undef should only be used for macros defined previously in the same file

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_0_4 {
    description = "MISRA Rule 19.0.4: #undef of unknown macro"
    severity    = LOW
    message     = "MISRA Rule 19.0.4 #undef of {name} without prior #define at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorUndefDirective
    match {
        (not name in fileDefinedMacros)
    }
}
```

### 用例 `testcases/19.0.4.cpp`

---

## Rule 19.1.1 — The defined preprocessor operator shall be used appropriately

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_19_1_1 {
    description = "MISRA Rule 19.1.1: defined used appropriately"
    severity    = MEDIUM
    message     = "MISRA Rule 19.1.1 inappropriate defined() at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTPreprocessorIfDirective
    match {
        condition matches ".*defined\\s+[A-Z_].*"  # not parenthesized
    }
}
```

### 用例 `testcases/19.1.1.cpp`

---

## Rule 19.1.2 — #else, #elif, #endif shall reside in same file as their #if/#ifdef/#ifndef

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_19_1_2 {
    description = "MISRA Rule 19.1.2: #else/#elif/#endif in same file"
    severity    = HIGH
    message     = "MISRA Rule 19.1.2 mismatched preprocessor at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTPreprocessorDirective
    match {
        directive matches "^#\\s*(else|elif|endif).*" and
        (not openingDirective.file == file)
    }
}
```

### 用例 `testcases/19.1.2.cpp`

---

## Rule 19.1.3 — All identifiers used in #if or #elif shall be defined prior to evaluation

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_19_1_3 {
    description = "MISRA Rule 19.1.3: #if identifier defined prior"
    severity    = HIGH
    message     = "MISRA Rule 19.1.3 undefined identifier in #if at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTPreprocessorIfDirective
    match {
        (not condition.identifiers subset of fileDefinedMacros)
    }
}
```

### 用例 `testcases/19.1.3.cpp`

---

## Rule 19.2.1 — Precautions to prevent header being included more than once

- **Category**: Required | **CWE**: CWE-1041

### DSL 实现
```properties
style MisraCpp_19_2_1 {
    description = "MISRA Rule 19.2.1: header inclusion guard"
    severity    = MEDIUM
    message     = "MISRA Rule 19.2.1 header '{name}' without include guard at {file}:{line}"
    cwe         = "CWE-1041"
    nodeType    = IASTPreprocessorIfndefDirective
    match {
        # 检查头文件是否使用 include guard
        (file endWith ".h" or file endWith ".hpp") and
        (not contains "#ifndef" and "#define" and "#endif")
    }
}
```

### 用例 `testcases/19.2.1.cpp`

---

## Rule 19.2.2 — #include directive shall be followed by <filename> or "filename"

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_19_2_2 {
    description = "MISRA Rule 19.2.2: #include shall use < > or \" \""
    severity    = HIGH
    message     = "MISRA Rule 19.2.2 invalid #include form at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTPreprocessorIncludeDirective
    match {
        (not (header matches "<.*>" or header matches "\".*\""))
    }
}
```

### 用例 `testcases/19.2.2.cpp`

---

## Rule 19.2.3 — ', ", \ and /*, // shall not occur in header file name

- **Category**: Required | **CWE**: CWE-78

### DSL 实现
```properties
style MisraCpp_19_2_3 {
    description = "MISRA Rule 19.2.3: invalid chars in header name"
    severity    = HIGH
    message     = "MISRA Rule 19.2.3 invalid char in header name at {file}:{line}"
    cwe         = "CWE-78"
    nodeType    = IASTPreprocessorIncludeDirective
    match {
        header matches ".*['\"\\\\/].*"  # ' " \  /
    }
}
```

### 用例 `testcases/19.2.3.cpp`

---

## Rule 19.3.1 — # and ## preprocessor operators should not be used

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_3_1 {
    description = "MISRA Rule 19.3.1: # and ## discouraged"
    severity    = LOW
    message     = "MISRA Rule 19.3.1 # or ## used at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorMacroDefinition
    match {
        body matches ".*[#]#?[a-zA-Z_].*"
    }
}
```

### 用例 `testcases/19.3.1.cpp`

---

## Rule 19.3.2 — A macro parameter following # shall not be immediately followed by ##

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_3_2 {
    description = "MISRA Rule 19.3.2: #x ## in macro"
    severity    = MEDIUM
    message     = "MISRA Rule 19.3.2 # param followed by ## at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorMacroDefinition
    match {
        body matches ".*#[a-zA-Z_]+.*##.*"
    }
}
```

### 用例 `testcases/19.3.2.cpp`

---

## Rule 19.3.3 — The argument to a mixed-use macro parameter shall not be subject to further expansion

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_3_3 {
    description = "MISRA Rule 19.3.3: macro param mixed-use expansion"
    severity    = MEDIUM
    message     = "MISRA Rule 19.3.3 mixed macro param at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorMacroDefinition
    match {
        # 启发式：参数在宏中同时被 # 和 非# 使用
        parameter.usedWithStringify and parameter.usedWithoutStringify
    }
}
```

### 用例 `testcases/19.3.3.cpp`

---

## Rule 19.3.4 — Parentheses shall be used to ensure macro arguments expanded appropriately

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_3_4 {
    description = "MISRA Rule 19.3.4: macro args should be parenthesized"
    severity    = MEDIUM
    message     = "MISRA Rule 19.3.4 unparenthesized arg at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorMacroDefinition
    match {
        # 启发式：参数出现在算术表达式中无括号
        (parameter.uses without parens) > 0
    }
}
```

### 用例 `testcases/19.3.4.cpp`

---

## Rule 19.3.5 — Tokens that look like a preprocessing directive shall not occur within a macro argument

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_3_5 {
    description = "MISRA Rule 19.3.5: directive-like tokens in macro arg"
    severity    = HIGH
    message     = "MISRA Rule 19.3.5 directive-like in macro arg at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorMacroDefinition
    match {
        body matches ".*#\\s*(include|define|undef|if|ifdef|ifndef|else|elif|endif|pragma|error|line).*"
    }
}
```

### 用例 `testcases/19.3.5.cpp`

---

## Rule 19.6.1 — The #pragma directive and _Pragma operator should not be used

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_19_6_1 {
    description = "MISRA Rule 19.6.1: #pragma and _Pragma discouraged"
    severity    = LOW
    message     = "MISRA Rule 19.6.1 #pragma at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTPreprocessorPragmaDirective
    match { kind == "PragmaDirective" }
}
```

### 用例 `testcases/19.6.1.cpp`

---

## 本章 CWE 覆盖

- CWE-78（OS Command Injection，header name injection 跨类借用）
- CWE-1004（Hazardous Code — Macros）
- CWE-1006（Bad Coding Style）
- CWE-1041（Use of Redundant Identifiers）
- CWE-758（UB / 规范违反）
