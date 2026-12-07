# Section 4.30 — Input/Output Library

> 源规范：MISRA-CPP-2023.pdf, p.221-223
> 条款数：2 Rule

---

## Rule 30.0.1 — The C Library input/output functions shall not be used

- **Category**: Required | **CWE**: CWE-242

### DSL 实现
```properties
family misra.cstdio-io {
    printf, fprintf, sprintf, snprintf, vprintf, vfprintf, vsprintf, vsnprintf,
    scanf, fscanf, sscanf, vscanf, vfscanf, vsscanf, wprintf, fwprintf, swprintf,
    vwprintf, vfwprintf, vswprintf, wscanf, fwscanf, swscanf, vwscanf, vfwscanf, vswscanf,
    fopen, fclose, freopen, fread, fwrite, fgetc, fgets, fputc, fputs, ungetc,
    getc, getchar, putc, putchar, gets, puts, feof, ferror, clearerr, fflush,
    ftell, fseek, fgetpos, fsetpos, rewind, perror, tmpfile, tmpnam, remove, rename
}

style MisraCpp_30_0_1 {
    description = "MISRA Rule 30.0.1: C stdio functions shall not be used"
    severity    = HIGH
    message     = "MISRA Rule 30.0.1 use of {function} at {file}:{line}"
    cwe         = "CWE-242"
    nodeType    = IASTFunctionCallExpression
    match {
        function in [misra.cstdio-io]
    }
}
```

### 用例 `testcases/30.0.1.cpp`

---

## Rule 30.0.2 — Reads and writes on the same file stream shall be separated by a positioning operation

- **Category**: Required | **CWE**: CWE-758

### DSL 实现
```properties
flow MisraCpp_30_0_2 {
    description = "MISRA Rule 30.0.2: read/write separated by positioning"
    ruleType    = GENERIC_TAINT
    severity    = HIGH
    message     = "MISRA Rule 30.0.2 no fseek between read and write at {file}:{line}"
    cwe         = "CWE-758"
    sources     = [@taint.sources]
    sinks       = [@taint.sinks]
}
```

### 用例 `testcases/30.0.2.cpp`

---

## 本章 CWE 覆盖

- CWE-242（Use of Inherently Dangerous Function）
- CWE-758（UB / 规范违反）
