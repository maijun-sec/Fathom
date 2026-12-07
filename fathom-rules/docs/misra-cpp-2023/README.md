# MISRA C++:2023 — Fathom SAST 规则支持设计

> 源规范：`MISRA-CPP-2023.pdf`（Licensed to: CodeSecure, Inc., 2024-01-28）
> 目标版本：C++17（ISO/IEC 14882:2017）
> 引擎：`fathom-rules` DSL（`taint` / `flow` / `style` + `family` + `suppress`）
> 实施仓库：`fathom-rules/src/main/resources/misra-cpp-2023/`

本目录是 Fathom 引擎对 **MISRA C++:2023** 全部指南的检查设计输出。
源规范共 **178 条指南**（174 Rule + 4 Directive），按 [C++17 标准](../DSL.md) 的章节顺序分为 **26 个分组**。

## 目录结构

```
fathom-rules/
├── docs/misra-cpp-2023/
│   ├── README.md                                # 本文件：总览 + 元信息
│   ├── section-4.X-<name>.md                    # 每节详细检查设计
│   └── testcases/
│       ├── 0.0.1.cpp                            # 每条规则一个 .cpp
│       ├── 0.0.2.cpp
│       └── ...
└── src/main/resources/misra-cpp-2023/
    ├── misra-cpp-2023-rules.properties          # 全部 style 规则（按章节分组）
    └── README.md                                # 规则文件说明
```

## 指南分类总览

| 分类              | 章节      | Rule  | Dir | 小计 | 重点检查类型                |
|------------------|----------|-------|-----|------|---------------------------|
| 语言独立问题       | 4.0      | 8     | 2   | 10   | 数据流 + 风格              |
| 一般原则          | 4.4      | 4     | 0   | 4    | 风格 + 标识符匹配          |
| 词法约定          | 4.5      | 11    | 1   | 12   | 字面量匹配 + 风格          |
| 基本概念          | 4.6      | 21    | 0   | 21   | 标识符 + 作用域 + 存储期   |
| 标准转换          | 4.7      | 9     | 0   | 9    | 类型转换 + 字面量          |
| 表达式            | 4.8      | 24    | 0   | 24   | cast 风格 + 自指 + 操作符  |
| 语句              | 4.9      | 11    | 0   | 11   | 控制流结构                 |
| 声明              | 4.10     | 8     | 0   | 8    | 声明风格                   |
| 声明符            | 4.11     | 5     | 0   | 5    | 数组 + 初始化              |
| 类                | 4.12     | 4     | 0   | 4    | 位域 + union               |
| 派生类            | 4.13     | 6     | 0   | 6    | virtual + override         |
| 成员访问控制      | 4.14     | 1     | 0   | 1    | 访问说明符                 |
| 特殊成员函数      | 4.15     | 7     | 1   | 8    | ctor/dtor + 拷贝           |
| 重载              | 4.16     | 3     | 0   | 3    | operator 风格              |
| 模板              | 4.17     | 1     | 0   | 1    | 显式特化                   |
| 异常处理          | 4.18     | 8     | 0   | 8    | throw/catch/ noexcept      |
| 预处理指令        | 4.19     | 16    | 0   | 16   | 宏 + include               |
| 语言支持库        | 4.21     | 12    | 0   | 12   | 禁函数                     |
| 诊断库            | 4.22     | 2     | 0   | 2    | assert / errno             |
| 通用工具库        | 4.23     | 1     | 0   | 1    | smart_ptr                  |
| 字符串库          | 4.24     | 2     | 0   | 2    | 禁 cstring                 |
| 本地化库          | 4.25     | 3     | 0   | 3    | locale 函数                |
| 容器库            | 4.26     | 1     | 0   | 1    | vector\<bool\>             |
| 算法库            | 4.28     | 5     | 0   | 5    | mutating 算法副作用        |
| 输入输出库        | 4.30     | 2     | 0   | 2    | C stdio 禁用               |
| **合计**          |          | **174** | **4** | **178** |                       |

## 实施策略

### 1. 规则实施分布

| 规则类型        | 数量  | 比例  | 适用条款示例                                            |
|---------------|------|------|------------------------------------------------------|
| `style` 规则   | ~150 | 84%  | 禁函数、风格约束、字面量、cast、声明结构                |
| `taint` 规则   | ~10  | 6%   | 0.1.2（返回值必须使用）、21.6.2（动态内存 RAII）         |
| `flow` 规则    | ~18  | 10%  | 0.3.2（不违反前置条件）、6.8.1（不超出生命周期）         |
| **合计**       | 178  | 100% |                                                      |

### 2. 关键设计原则

1. **最小惊讶**：每条规则使用规范原文的 `Rule X.Y.Z` 作为 `id` 前缀，rule 文件中以 `MisraCpp_<X_Y_Z>` 命名（避免与现有规则冲突）。
2. **报告溯源**：每条 finding 的 `message` 包含 `MISRA Rule X.Y.Z` 前缀，便于审计追溯。
3. **CWE 映射**：在 Appendix B 之外，规范本身未给出 CWE 编号，我们按"安全相关性"补充 CWE（参考 MISRA C:2012 与 CWE 数据库）。
4. **Decidable 优先**：标记为 `Decidable, Single Translation Unit` 的条款先用纯 AST 风格规则实现；`Undecidable, System` 的条款明确标注"需全程序分析"并保留为 DFA 规则。
5. **不能静态判定 → 不发报告**：附录 A 中标 `Advisory` 的条款若无法 100% 准确判定，按"低置信"处理（仅在确切匹配时报告）。

### 3. family 复用

按规范章节统一抽象出 family，避免重复定义：

```
misra.cstring.libc-functions    → atof, atoi, atol, atoll, system, ...
misra.cstdio.libc-io             → printf, scanf, fopen, fread, ...
misra.locale.libc-locale         → setlocale, getenv, localeconv, ...
misra.special-memfn              → std::move, std::forward, std::move_if_noexcept
misra.dynamic-memory             → operator new, operator delete, malloc, free
```

## 详细设计文档

| 章节 | 标题 | 条款数 | 文档 |
|------|------|-------|------|
| 4.0  | Language independent issues   | 10 | [section-4.0-language-independent.md](section-4.0-language-independent.md) |
| 4.4  | General principles            | 4  | [section-4.4-general-principles.md](section-4.4-general-principles.md) |
| 4.5  | Lexical conventions           | 12 | [section-4.5-lexical-conventions.md](section-4.5-lexical-conventions.md) |
| 4.6  | Basic concepts                | 21 | [section-4.6-basic-concepts.md](section-4.6-basic-concepts.md) |
| 4.7  | Standard conversions          | 9  | [section-4.7-standard-conversions.md](section-4.7-standard-conversions.md) |
| 4.8  | Expressions                   | 24 | [section-4.8-expressions.md](section-4.8-expressions.md) |
| 4.9  | Statements                    | 11 | [section-4.9-statements.md](section-4.9-statements.md) |
| 4.10 | Declarations                  | 8  | [section-4.10-declarations.md](section-4.10-declarations.md) |
| 4.11 | Declarators                   | 5  | [section-4.11-declarators.md](section-4.11-declarators.md) |
| 4.12 | Classes                       | 4  | [section-4.12-classes.md](section-4.12-classes.md) |
| 4.13 | Derived classes               | 6  | [section-4.13-derived-classes.md](section-4.13-derived-classes.md) |
| 4.14 | Member access control         | 1  | [section-4.14-member-access-control.md](section-4.14-member-access-control.md) |
| 4.15 | Special member functions      | 8  | [section-4.15-special-member-functions.md](section-4.15-special-member-functions.md) |
| 4.16 | Overloading                   | 3  | [section-4.16-overloading.md](section-4.16-overloading.md) |
| 4.17 | Templates                     | 1  | [section-4.17-templates.md](section-4.17-templates.md) |
| 4.18 | Exception handling            | 8  | [section-4.18-exception-handling.md](section-4.18-exception-handling.md) |
| 4.19 | Preprocessing directives      | 16 | [section-4.19-preprocessing-directives.md](section-4.19-preprocessing-directives.md) |
| 4.21 | Language support library      | 12 | [section-4.21-language-support-library.md](section-4.21-language-support-library.md) |
| 4.22 | Diagnostics library           | 2  | [section-4.22-diagnostics-library.md](section-4.22-diagnostics-library.md) |
| 4.23 | General utilities library     | 1  | [section-4.23-general-utilities-library.md](section-4.23-general-utilities-library.md) |
| 4.24 | Strings library               | 2  | [section-4.24-strings-library.md](section-4.24-strings-library.md) |
| 4.25 | Localization library          | 3  | [section-4.25-localization-library.md](section-4.25-localization-library.md) |
| 4.26 | Containers library            | 1  | [section-4.26-containers-library.md](section-4.26-containers-library.md) |
| 4.28 | Algorithms library            | 5  | [section-4.28-algorithms-library.md](section-4.28-algorithms-library.md) |
| 4.30 | Input/output library          | 2  | [section-4.30-io-library.md](section-4.30-io-library.md) |

## 附录：与 CWE 的对应关系（部分）

| MISRA Rule | CWE       | 说明                              |
|------------|-----------|----------------------------------|
| 0.3.2      | CWE-754   | 不检查前置条件 → 错误处理不当     |
| 6.5.1 / 6.5.2 | CWE-829 | 外部链接函数未声明在头文件        |
| 7.0.1 / 7.0.2 | CWE-704 | 不安全类型转换                    |
| 8.2.2      | CWE-704   | C-style cast 隐藏类型转换         |
| 8.2.5      | CWE-843   | reinterpret_cast → 访问越界       |
| 11.6.2     | CWE-457   | 未初始化变量使用                  |
| 15.8.1     | CWE-826   | 自赋值未处理                      |
| 18.1.1     | CWE-460   | 异常对象为裸指针                  |
| 19.0.2     | CWE-1004 | 宏隐藏控制流                      |
| 21.6.1     | CWE-401   | 动态内存生命周期                  |
| 21.6.2     | CWE-762   | 不匹配内存管理 API                |
| 21.6.3     | CWE-415  | 双重释放                          |
| 21.10.x    | CWE-242   | 危险函数：setjmp/longjmp/signal   |
| 24.5.1     | CWE-242   | isalpha/isdigit 行为依赖 locale   |
| 24.5.2     | CWE-120   | memcpy/memmove 缓冲区溢出风险     |
| 30.0.1     | CWE-242   | C stdio 行为依赖全局 locale       |

## 验证策略

1. **加载验证**：`RuleSetLoader.loadFromText` 能在 boot 时正确解析所有 178 条规则
2. **匹配验证**：每个 .cpp 用例至少包含一个 `// Non-compliant` 示例（应触发）和一个 `// Compliant` 示例（不应触发）
3. **回归验证**：在 CI 中跑 `fathom-rules` 的 mvn test，确保不破坏现有 11 条默认规则
4. **CWE 标记**：每条规则报告时带 CWE 编号，方便安全审计系统聚合
