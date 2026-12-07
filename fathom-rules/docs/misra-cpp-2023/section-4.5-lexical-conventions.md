# Section 4.5 — Lexical Conventions

> 源规范：MISRA-CPP-2023.pdf, p.33-42
> 条款数：11 Rule + 1 Directive = 12
> 主要检查类型：style（字面量、注释、标识符字面匹配）

本章节主要处理 C++ 源文件的词法层面（literal / identifier / comment / trigraph 等），大多数条款可以靠精确字符串匹配实现。

---

## Rule 5.0.1 — Trigraph-like sequences should not be used

- **Category**: Advisory
- **CWE**: CWE-758

### 检测点
- `??=` `??(` `??<` `??>` 等 trigraphs（实际由编译器支持，C++17 已移除但部分工具链兼容）
- 替代品 `<::>` `<%%>` 等 digraphs

### DSL 实现
```properties
style MisraCpp_5_0_1 {
    description = "MISRA Rule 5.0.1: trigraph-like sequences should not be used"
    severity    = LOW
    message     = "MISRA Rule 5.0.1 trigraph/digraph at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTToken
    match {
        rawSignature matches "\\?\\?[=/()<>!'-]"
    }
}
```

### 用例
`testcases/5.0.1.cpp`

---

## Rule 5.7.1 — The character sequence /* shall not be used within a C-style comment

- **Category**: Required
- **CWE**: CWE-546

### 检测点
注释内容中包含 `/*`

### DSL 实现
```properties
style MisraCpp_5_7_1 {
    description = "MISRA Rule 5.7.1: /* shall not appear inside a C-style comment"
    severity    = MEDIUM
    message     = "MISRA Rule 5.7.1 nested /* in comment at {file}:{line}"
    cwe         = "CWE-546"
    nodeType    = IASTComment
    match {
        kind == "Comment" and rawSignature matches "/\\*.*/\\*.*\\*/"
    }
}
```

### 用例
`testcases/5.7.1.cpp`

---

## Dir 5.7.2 — Sections of code should not be "commented out"

- **Category**: Advisory (Directive)
- **CWE**: CWE-546

### 检测点
大段代码被 `//` 或 `/* */` 包住而非直接删除。

### DSL 实现
```properties
style MisraCpp_5_7_2 {
    description = "MISRA Dir 5.7.2: code should not be commented out"
    severity    = INFO
    message     = "MISRA Dir 5.7.2 commented-out code at {file}:{line}"
    cwe         = "CWE-546"
    nodeType    = IASTComment
    match {
        kind == "Comment" and
        rawSignature matches ".*\\b(int|void|char|float|double|class|struct|return|if|else|for|while|do|switch|break|continue|namespace|template|typename)\\b.*"
    }
}
```

### 用例
`testcases/5.7.2.cpp`

---

## Rule 5.7.3 — Line-splicing shall not be used in // comments

- **Category**: Required
- **CWE**: CWE-546

### 检测点
`// ...\` 形式（反斜杠换行）

### DSL 实现
```properties
style MisraCpp_5_7_3 {
    description = "MISRA Rule 5.7.3: line-splicing shall not be used in // comments"
    severity    = LOW
    message     = "MISRA Rule 5.7.3 line-splicing in // comment at {file}:{line}"
    cwe         = "CWE-546"
    nodeType    = IASTComment
    match {
        kind == "Comment" and rawSignature matches "\\\\\\s*\\n"
    }
}
```

### 用例
`testcases/5.7.3.cpp`

---

## Rule 5.10.1 — User-defined identifiers shall have an appropriate form

- **Category**: Required
- **CWE**: CWE-1006

### 检测点
- 标识符使用保留名（前导双下划线、`_` 后大写字母）
- 与 C++ 标准库标识符冲突
- 名字长度 > 31 字符（实现限制）
- 标识符与类型名同名

### DSL 实现
```properties
style MisraCpp_5_10_1 {
    description = "MISRA Rule 5.10.1: user-defined identifiers shall have an appropriate form"
    severity    = MEDIUM
    message     = "MISRA Rule 5.10.1 reserved-name identifier '{name}' at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTName
    match {
        name matches "^__.*" or
        name matches "^_[A-Z].*" or
        length > 31
    }
}
```

### 用例
`testcases/5.10.1.cpp`

---

## Rule 5.13.1 — Within character literals and non raw-string literals, \ shall only be used to form a defined escape sequence or universal character name

- **Category**: Required
- **CWE**: CWE-758

### 检测点
`'\z'` `"\q"` 等非定义转义

### DSL 实现
```properties
style MisraCpp_5_13_1 {
    description = "MISRA Rule 5.13.1: \\ only in defined escape sequences"
    severity    = LOW
    message     = "MISRA Rule 5.13.1 undefined escape at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        rawSignature matches "'\\\\[^\\\\'\"?abfnrtvxu0-7xuUN'"".]' or
        rawSignature matches "\"\\\\[^\\\\'\"?abfnrtvxu0-7xuUN""]*\""
    }
}
```

### 用例
`testcases/5.13.1.cpp`

---

## Rule 5.13.2 — Octal escape sequences, hexadecimal escape sequences and universal character names shall be terminated

- **Category**: Required
- **CWE**: CWE-758

### 检测点
`\x` 后面无终止符、`\u` 后面 4 个 hex 未完成

### DSL 实现
```properties
style MisraCpp_5_13_2 {
    description = "MISRA Rule 5.13.2: escape sequences shall be terminated"
    severity    = LOW
    message     = "MISRA Rule 5.13.2 unterminated escape at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        rawSignature matches "'\\\\x[^'\\\\]*'" or
        rawSignature matches "'\\\\u[^'\\\\]{0,3}'" or
        rawSignature matches "'\\\\U[^'\\\\]{0,7}'"
    }
}
```

### 用例
`testcases/5.13.2.cpp`

---

## Rule 5.13.3 — Octal constants shall not be used

- **Category**: Required
- **CWE**: CWE-758

### 检测点
以 `0` 开头的整数字面量（八进制）

### DSL 实现
```properties
style MisraCpp_5_13_3 {
    description = "MISRA Rule 5.13.3: octal constants shall not be used"
    severity    = MEDIUM
    message     = "MISRA Rule 5.13.3 octal constant at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        kind == "Integer" and
        rawSignature matches "^0[0-7]+[uUlL]*$"
    }
}
```

### 用例
`testcases/5.13.3.cpp`

---

## Rule 5.13.4 — Unsigned integer literals shall be appropriately suffixed

- **Category**: Required
- **CWE**: CWE-758

### 检测点
字面量值超出 `int` 但无 `u` / `U` 后缀

### DSL 实现
```properties
style MisraCpp_5_13_4 {
    description = "MISRA Rule 5.13.4: unsigned integer literals appropriately suffixed"
    severity    = LOW
    message     = "MISRA Rule 5.13.4 large integer literal missing u/U suffix at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        kind == "Integer" and
        rawSignature matches "^[0-9]+$" and
        # 简单启发式：>= 2^31
        (rawSignature in [2147483648, 4294967295, 4294967296])
    }
}
```

### 用例
`testcases/5.13.4.cpp`

---

## Rule 5.13.5 — The lowercase form of L shall not be used as the first character in a literal suffix

- **Category**: Required
- **CWE**: CWE-758

### 检测点
`42l` `100ull` 等含小写 `l` 的字面量

### DSL 实现
```properties
style MisraCpp_5_13_5 {
    description = "MISRA Rule 5.13.5: lowercase l shall not be first char in literal suffix"
    severity    = LOW
    message     = "MISRA Rule 5.13.5 lowercase l in literal suffix at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        rawSignature matches "[0-9]+l(u|ll|llu)?$" or
        rawSignature matches "[0-9]+l$"
    }
}
```

### 用例
`testcases/5.13.5.cpp`

---

## Rule 5.13.6 — An integer-literal of type long long shall not use a single L or l in any suffix

- **Category**: Required
- **CWE**: CWE-758

### 检测点
long long 必须用 `LL` 不能用 `L` 或 `l` 单个

### DSL 实现
```properties
style MisraCpp_5_13_6 {
    description = "MISRA Rule 5.13.6: long long literal shall use LL not L/l"
    severity    = LOW
    message     = "MISRA Rule 5.13.6 long long literal missing LL suffix at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        rawSignature matches "[0-9]+(L|uL|Ul|u)(u|U)?$"
    }
}
```

### 用例
`testcases/5.13.6.cpp`

---

## Rule 5.13.7 — String literals with different encoding prefixes shall not be concatenated

- **Category**: Required
- **CWE**: CWE-758

### 检测点
`u8"a" + L"b"` 等不同编码字面量相邻

### DSL 实现
```properties
style MisraCpp_5_13_7 {
    description = "MISRA Rule 5.13.7: string literals with different prefixes shall not be concatenated"
    severity    = LOW
    message     = "MISRA Rule 5.13.7 mixed-prefix string concatenation at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTLiteral
    match {
        # 检查相邻 literal 的 prefix 不同
        kind == "String" and
        (parent.kind == "BinaryExpression" and parent.operator == "+") and
        # 实际判定需要 peer 字面量；此处仅作匹配信号
        rawSignature matches "^(u8|u|U|L)\".*\"$"
    }
}
```

### 用例
`testcases/5.13.7.cpp`

---

## 本章 CWE 覆盖

- CWE-546（Suspicious Comment）
- CWE-758（Undefined Behavior）
- CWE-1006（Bad Coding Style — Identifier Naming）
- CWE-1041（Use of Redundant Identifiers）
