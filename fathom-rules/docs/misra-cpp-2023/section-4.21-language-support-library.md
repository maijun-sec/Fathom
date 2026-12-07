# Section 4.21 — Language Support Library

> 源规范：MISRA-CPP-2023.pdf, p.194-205
> 条款数：12 Rule
> 主要检查类型：style（禁用函数 / 动态内存）

---

## Rule 21.2.1 — atof, atoi, atol, atoll from <cstdlib> shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
family misra.cstdlib-conversion {
    atof, atoi, atol, atoll
}

style MisraCpp_21_2_1 {
    description = "MISRA Rule 21.2.1: atof/atoi/atol/atoll shall not be used"
    severity    = MEDIUM
    message     = "MISRA Rule 21.2.1 use of {function} at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.cstdlib-conversion]
    }
}
```

### 用例 `testcases/21.2.1.cpp`

---

## Rule 21.2.2 — String handling from <cstring>, <cstdlib>, <cwchar>, <cinttypes> shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
family misra.cstring-functions {
    strcpy, strncpy, strcat, strncat, strcmp, strncmp, strchr, strrchr,
    strlen, strstr, strtok, strspn, strcspn, strpbrk,
    wcscpy, wcsncpy, wcscat, wcsncat, wcscmp, wcsncmp, wcschr, wcsrchr,
    wcslen, wcsstr, wcstok, memcpy, memmove, memcmp, memchr, memset
}

style MisraCpp_21_2_2 {
    description = "MISRA Rule 21.2.2: C string functions shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 21.2.2 use of {function} at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.cstring-functions]
    }
}
```

### 用例 `testcases/21.2.2.cpp`

---

## Rule 21.2.3 — system from <cstdlib> shall not be used

- **Category**: Required | **CWE**: CWE-78

### DSL 实现
```properties
style MisraCpp_21_2_3 {
    description = "MISRA Rule 21.2.3: system() shall not be used"
    severity    = CRITICAL
    message     = "MISRA Rule 21.2.3 use of system() at {file}:{line}"
    cwe         = "CWE-78"
    nodeType    = IASTFunctionCallExpression
    match { function == "system" }
}
```

### 用例 `testcases/21.2.3.cpp`

---

## Rule 21.2.4 — macro offsetof shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
style MisraCpp_21_2_4 {
    description = "MISRA Rule 21.2.4: offsetof shall not be used"
    severity    = MEDIUM
    message     = "MISRA Rule 21.2.4 use of offsetof at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTIdExpression
    match { name == "offsetof" }
}
```

### 用例 `testcases/21.2.4.cpp`

---

## Rule 21.6.1 — Dynamic memory should not be used

- **Category**: Advisory | **CWE**: CWE-401

### DSL 实现
```properties
family misra.dynamic-memory {
    new, delete, new[], delete[], malloc, calloc, realloc, free, aligned_alloc
}

style MisraCpp_21_6_1 {
    description = "MISRA Rule 21.6.1: dynamic memory should not be used"
    severity    = LOW
    message     = "MISRA Rule 21.6.1 dynamic allocation {function} at {file}:{line}"
    cwe         = "CWE-401"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.dynamic-memory]
    }
}
```

### 用例 `testcases/21.6.1.cpp`

---

## Rule 21.6.2 — Dynamic memory shall be managed automatically

- **Category**: Required | **CWE**: CWE-762

### DSL 实现
```properties
style MisraCpp_21_6_2 {
    description = "MISRA Rule 21.6.2: dynamic memory shall be RAII-managed"
    severity    = HIGH
    message     = "MISRA Rule 21.6.2 raw new/delete at {file}:{line}"
    cwe         = "CWE-762"
    nodeType    = IASTNewExpression
    match {
        kind == "NewExpression" or kind == "DeleteExpression"
    }
}
```

### 用例 `testcases/21.6.2.cpp`

---

## Rule 21.6.3 — Advanced memory management shall not be used

- **Category**: Required | **CWE**: CWE-415

### DSL 实现
```properties
family misra.advanced-memory {
    std::allocator, std::allocator_traits, std::raw_storage_iterator,
    std::get_temporary_buffer, std::return_temporary_buffer
}

style MisraCpp_21_6_3 {
    description = "MISRA Rule 21.6.3: advanced memory management not allowed"
    severity    = HIGH
    message     = "MISRA Rule 21.6.3 advanced memory at {file}:{line}"
    cwe         = "CWE-415"
    nodeType    = IASTIdExpression
    match {
        name in [misra.advanced-memory]
    }
}
```

### 用例 `testcases/21.6.3.cpp`

---

## Rule 21.6.4 — If a project defines either a sized or unsized version of a global operator delete, then both shall be defined

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_21_6_4 {
    description = "MISRA Rule 21.6.4: sized/unsized operator delete both required"
    severity    = HIGH
    message     = "MISRA Rule 21.6.4 missing operator delete overload at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTFunctionDefinition
    match {
        name in ["operator delete", "operator delete[]"] and
        # 启发式：检查 TU 中另一个重载未定义
        (not companionDelete exists)
    }
}
```

### 用例 `testcases/21.6.4.cpp`

---

## Rule 21.6.5 — A pointer to an incomplete class type shall not be deleted

- **Category**: Required | **CWE**: CWE-1079

### DSL 实现
```properties
style MisraCpp_21_6_5 {
    description = "MISRA Rule 21.6.5: incomplete class type shall not be deleted"
    severity    = HIGH
    message     = "MISRA Rule 21.6.5 delete of incomplete class at {file}:{line}"
    cwe         = "CWE-1079"
    nodeType    = IASTDeleteExpression
    match {
        operand.type.isIncomplete == true
    }
}
```

### 用例 `testcases/21.6.5.cpp`

---

## Rule 21.10.1 — The features of <cstdarg> shall not be used

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
family misra.stdarg {
    va_list, va_start, va_arg, va_end, va_copy
}

style MisraCpp_21_10_1 {
    description = "MISRA Rule 21.10.1: <cstdarg> shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 21.10.1 va_*/va_list at {file}:{line}"
    cwe         = "CWE-758"
    nodeType    = IASTIdExpression
    match {
        name in [misra.stdarg]
    }
}
```

### 用例 `testcases/21.10.1.cpp`

---

## Rule 21.10.2 — The standard header file <csetjmp> shall not be used

- **Category**: Required | **CWE**: CWE-242

### DSL 实现
```properties
style MisraCpp_21_10_2 {
    description = "MISRA Rule 21.10.2: <csetjmp> shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 21.10.2 setjmp/longjmp at {file}:{line}"
    cwe         = "CWE-242"
    nodeType    = IASTIdExpression
    match {
        name in ["setjmp", "longjmp"]
    }
}
```

### 用例 `testcases/21.10.2.cpp`

---

## Rule 21.10.3 — The facilities provided by <csignal> shall not be used

- **Category**: Required | **CWE**: CWE-242

### DSL 实现
```properties
family misra.signal-functions {
    signal, raise, sigaction, sigprocmask, kill, pthread_sigmask, sigwait,
    sighold, sigset, sigignore, sigpause
}

style MisraCpp_21_10_3 {
    description = "MISRA Rule 21.10.3: <csignal> shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 21.10.3 signal function {function} at {file}:{line}"
    cwe         = "CWE-242"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.signal-functions]
    }
}
```

### 用例 `testcases/21.10.3.cpp`

---

## 本章 CWE 覆盖

- CWE-78（OS Command Injection — system）
- CWE-242（Use of Inherently Dangerous Function）
- CWE-401（Missing Release of Memory）
- CWE-415（Double Free）
- CWE-758（UB / 规范违反）
- CWE-762（Mismatched Memory Management Routines）
- CWE-1079（Parent Class without Virtual Destructor）
