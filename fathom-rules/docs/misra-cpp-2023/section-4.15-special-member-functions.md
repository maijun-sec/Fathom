# Section 4.15 — Special Member Functions

> 源规范：MISRA-CPP-2023.pdf, p.151-165
> 条款数：7 Rule + 1 Directive = 8
> 主要检查类型：style（特殊成员函数 + ctor/dtor）

---

## Rule 15.0.1 — Special member functions shall be provided appropriately

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_15_0_1 {
    description = "MISRA Rule 15.0.1: special member functions appropriate"
    severity    = MEDIUM
    message     = "MISRA Rule 15.0.1 special member missing at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTClassDeclaration
    match {
        # 类有指针成员但未提供 ctor/dtor/拷贝
        hasPointerMember and
        (not hasDestructor and
         not hasCopyConstructor)
    }
}
```

### 用例 `testcases/15.0.1.cpp`

---

## Rule 15.0.2 — User-provided copy and move member functions of a class should have appropriate signatures

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_15_0_2 {
    description = "MISRA Rule 15.0.2: copy/move signatures appropriate"
    severity    = INFO
    message     = "MISRA Rule 15.0.2 {name} signature issue at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTMethodDeclaration
    match {
        (rawSignature matches ".*operator\\s*\\(.*\\).*") and
        (not parameter[0].type matches ".*const.*" or
         not parameter[0].type matches ".*&.*")
    }
}
```

### 用例 `testcases/15.0.2.cpp`

---

## Rule 15.1.1 — An object's dynamic type shall not be used from within its constructor or destructor

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_15_1_1 {
    description = "MISRA Rule 15.1.1: no virtual call from ctor/dtor"
    severity    = HIGH
    message     = "MISRA Rule 15.1.1 virtual call in ctor/dtor at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTMethodCallExpression
    match {
        method.isVirtual == true and
        (ancestor.kind == "Constructor" or
         ancestor.kind == "Destructor")
    }
}
```

### 用例 `testcases/15.1.1.cpp`

---

## Rule 15.1.2 — All constructors of a class should explicitly initialize all of its virtual base classes and immediate base classes

- **Category**: Advisory | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_15_1_2 {
    description = "MISRA Rule 15.1.2: explicitly initialize base classes"
    severity    = LOW
    message     = "MISRA Rule 15.1.2 missing base init at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTConstructor
    match {
        hasBaseClass and
        (not (memberInitList contains baseClass.name))
    }
}
```

### 用例 `testcases/15.1.2.cpp`

---

## Rule 15.1.3 — Conversion operators and constructors callable with single argument shall be explicit

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_15_1_3 {
    description = "MISRA Rule 15.1.3: single-arg ctor/conversion shall be explicit"
    severity    = HIGH
    message     = "MISRA Rule 15.1.3 implicit conversion at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTConstructor
    match {
        parameterCount == 1 and
        (not rawSignature matches ".*\\bexplicit\\b.*")
    }
}
```

### 用例 `testcases/15.1.3.cpp`

---

## Rule 15.1.4 — All direct, non-static data members of a class should be initialized before the class object is accessible

- **Category**: Advisory | **CWE**: CWE-456

### DSL 实现
```properties
style MisraCpp_15_1_4 {
    description = "MISRA Rule 15.1.4: data members initialized before accessible"
    severity    = LOW
    message     = "MISRA Rule 15.1.4 uninit member '{name}' at {file}:{line}"
    cwe         = "CWE-456"
    nodeType    = IASTFieldDeclaration
    match {
        initializer == null and
        (not rawSignature matches ".*\\bdefault\\b.*")
    }
}
```

### 用例 `testcases/15.1.4.cpp`

---

## Rule 15.1.5 — A class shall only define an initializer-list constructor when it is the only constructor

- **Category**: Required | **CWE**: CWE-1006

### DSL 实现
```properties
style MisraCpp_15_1_5 {
    description = "MISRA Rule 15.1.5: init-list ctor shall be only ctor"
    severity    = HIGH
    message     = "MISRA Rule 15.1.5 init-list mixed with other ctors at {file}:{line}"
    cwe         = "CWE-1006"
    nodeType    = IASTClassDeclaration
    match {
        hasInitListConstructor and
        hasOtherConstructor
    }
}
```

### 用例 `testcases/15.1.5.cpp`

---

## Dir 15.8.1 — User-provided copy assignment and move assignment operators shall handle self-assignment

- **Category**: Required (Directive) | **CWE**: CWE-826

### DSL 实现
```properties
style MisraCpp_15_8_1 {
    description = "MISRA Dir 15.8.1: copy/move assignment shall handle self-assignment"
    severity    = HIGH
    message     = "MISRA Dir 15.8.1 self-assignment not handled at {file}:{line}"
    cwe         = "CWE-826"
    nodeType    = IASTMethodDeclaration
    match {
        (rawSignature matches ".*operator\\s*=\\s*\\(.*\\).*") and
        (not body contains "if.*this.*&")
    }
}
```

### 用例 `testcases/15.8.1.cpp`

---

## 本章 CWE 覆盖

- CWE-456（Missing Initialization）
- CWE-826（Expected Properties Not Referenced / Lost Pointer Owner）
- CWE-1079（Parent Class without Virtual Destructor）
- CWE-1006（Bad Coding Style）
