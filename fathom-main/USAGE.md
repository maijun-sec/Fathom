# fathom-scan 使用说明

`fathom-scan` 是 Fathom C/C++ 静态分析引擎的统一入口，R113 引入。它把"编译数据库解析 → TAC 生成 → 数据流分析 → 报告输出"封装成一条 CLI 流水线，可直接用于本地审查、CI 卡点、SARIF 下游等场景。

---

## 目录

- [快速开始](#快速开始)
- [命令行参数](#命令行参数)
- [配置文件（YAML）](#配置文件yaml)
- [规则机制（RuleId）](#规则机制ruleid)
- [报告格式](#报告格式)
- [缓存机制](#缓存机制)
- [并行流水线](#并行流水线)
- [常见用法](#常见用法)
- [退出码与故障排查](#退出码与故障排查)
- [扩展点](#扩展点)

---

## 快速开始

```bash
# 1. 扫整个目录，使用默认 14 条规则，结果输出到 stdout
fathom-scan ./src

# 2. 跑单条规则，输出到 NDJSON
fathom-scan --rule USE_AFTER_FREE -o report.ndjson ./src

# 3. 跑 CMake / Make 项目（提供 compile_commands.json）
fathom-scan build/compile_commands.json -o build/report.ndjson

# 4. 扫单个源文件（自动合成临时 compile_commands.json）
fathom-scan --std c++17 suspicious.c

# 5. 配置文件
fathom-scan -c fathom.yaml -o report.json
```

---

## 命令行参数

```
fathom-scan [options] <input>
```

`<input>` 可以是：

| 形式                          | 含义                                              |
|------------------------------|---------------------------------------------------|
| 目录                         | 文件夹模式，自动按扩展名收集 `.c` / `.cpp` / `.cc` |
| `compile_commands.json` 文件 | compile-db 模式，按 `clang` 的标准 JSON 解析       |
| 单个 `.c` / `.cpp` 文件      | 自动在 temp 目录合成 compile-db，保持流水线统一   |

> **Clang 前端会先把编译库过一遍编译命令捕获工具。** 捕获工具负责把构建
> 真正用的编译命令翻译成 clang 拼写（MSVC 的 `/I`、`/D`、`/std:` 之类
> libclang 不认），并保留每个条目的工作目录与编译单元。编译库本来就是
> clang 拼写时就原样使用。翻译这一步**不在本仓实现**——本仓再放一份切换表
> 就等于有两份 bug，而曾经那份手写翻译丢过宏的值、丢过包含目录，还把强制
> 包含的头当成了源文件。
>
> 捕获工具找不到时报错并给出安装提示，不会退回「自己翻译一遍」。

### 参数一览

| 短 / 长                       | 说明                                                                              |
|------------------------------|---------------------------------------------------------------------------------|
| `-h, --help`                 | 打印帮助信息                                                                       |
| `-V, --version`              | 打印引擎版本并退出                                                                  |
| `-c, --config FILE`          | 加载 YAML 配置（与 CLI 同时存在时 CLI 优先级更高）                                    |
| `-i, --input PATH`           | 输入路径（与位置参数等价）                                                           |
| `-o, --output PATH`          | 报告输出。`.json` 结尾走 aggregate；`.ndjson`（或非 `.json`）走流式 NDJSON；省略则到 stdout |
| `--cache PATH`               | TAC 缓存目录（默认 `./.fathom-cache`）                                              |
| `--no-cache`                 | 关闭缓存                                                                            |
| `--define KEY=VAL`           | 添加预定义宏，可覆盖内置 builtin（`LLONG_MAX`、`INT_MAX` 等）                         |
| `--include PATH`             | 添加 `-I` 头文件搜索路径，可重复                                                       |
| `--std STD`                  | 语言标准，如 `c++17`、`c11`、`gnu11`                                                 |
| `--no-builtin-headers`       | 关闭强制内建的 system 头（如 `<stddef.h>`、`<inttypes.h>`）模型                        |
| `--target TRIPLE`            | 固定 Clang 目标三元组；默认由编译库里的编译器推导                                     |
| `--ccap PATH`                | 编译命令捕获工具（CommandCapture）的可执行文件；默认自动发现                          |
| `-r, --rule SPEC`            | 启用一条规则（重复可指定多条），SPEC 见下                                              |
| `-p, --parallel N`           | 并行度（TAC 阶段、DFA 阶段共用的 worker 数）。`0` = 自动（`# CPUs`）                   |
| `-q, --quiet`                | 关闭进度输出到 stderr                                                               |
| `--aggregate-json`           | 即使 `.ndjson` 后缀也强制走 aggregate JSON                                            |
| `--pretty` / `--no-pretty`   | 显式指定是否缩进 JSON（默认：aggregate 缩进，NDJSON 单行）                              |
| `--fail-on-parse-error`      | 解析失败时退出码从 0 升为 1；默认继续并跳过该 TU                                        |

### `--rule` 的三种写法

```bash
fathom-scan -r NULL_POINTER_DEREFERENCE ./src         # 按 UPPER_SNAKE_CASE 名
fathom-scan -r 7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b  # 按 UUID
fathom-scan -r 7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b,NULL_POINTER_DEREFERENCE  # UUID,name 复合
```

> **为什么不直接用类名？** UUID 是规则身份的"合同"——CI 基线、抑制文件、跨工具集成都依赖它。规则名只是稳定别名。

---

## 配置文件（YAML）

`fathom-scan` 接受一份 YAML 配置文件。CLI 参数会**覆盖**文件中相同字段（"later wins"）。

最小配置（`fathom.yaml`）：

```yaml
# 必需：扫描入口
input: ./src

# 报告输出（可选，默认 stdout）
output: ./build/fathom-report.ndjson

# 缓存目录（可选；null 或省略 = 关闭）
cache: ./.fathom-cache

# 并行度：0 = 自动
parallelism: 0

# 启用的规则（留空 = 跑全部 14 条内置规则）
rules: []

# 解析器选项
parser:
  languageStandard: c++17
  useBuiltinHeaders: true
  failOnParseError: false

# 额外 -D 宏
macros:
  SIZE_LONG: "8"     # 强制 long 是 8 字节（LP64 平台默认就是这个）
  USE_MY_RUNTIME: "1"

# 额外 -I 路径
includes:
  - ./include
  - ./third_party/headers

# 输出格式
output-options:
  ndjson: true
  pretty: false
  logProgress: true
```

完整配置（`fathom.full.yaml`）：

```yaml
input: ./src
output: ./build/fathom-report.ndjson
cache: ./.fathom-cache
parallelism: 8

# 只跑部分规则；用名字或 UUID 都行
rules:
  - NULL_POINTER_DEREFERENCE
  - 9d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a   # USE_AFTER_FREE
  - INTEGER_OVERFLOW
  - DIVIDE_BY_ZERO

# 注册一条不在内置 14 条里的自定义规则（走 ServiceLoader 的预留位）
customRules:
  - id: 4e8d2a73-1e6f-4b9c-8a35-7d1f3c8e2b94
    name: MY_PROJECT_SANITY
    javaClass: com.example.MySanityChecker
    description: "Project-specific sanity rule"
    severity: MEDIUM        # LOW | MEDIUM | HIGH | CRITICAL
    type: CODE_SMELL        # VULNERABILITY | CODE_SMELL
    cwe: ""                 # 留空 = 非 CWE
    tags: [project, custom]
    enabled: true

# 解析器
parser:
  languageStandard: c++17
  useBuiltinHeaders: true
  failOnParseError: false

# 宏定义
macros:
  SIZE_LONG: "8"

# -I 路径
includes:
  - ./include

# 报告输出
output-options:
  ndjson: true
  pretty: false
  logProgress: true
```

### 配置合并优先级

```
defaults()      <- 内置默认
        |
        v
loadFromYaml()  <- 你的 fathom.yaml
        |
        v
CLI flags       <- --rule / --output / --define ...
```

后一步覆盖前一步的同名字段。

---

## 规则机制（RuleId）

每条规则都有 **UUID**（身份合同，**永不变化**）+ **UPPER_SNAKE_CASE 名字**（人类可读别名）两段标识。规则 UUID 在发布时由项目锁定——任何 CWE-IDs 上的语义变更都必须保留旧 UUID。

### 内置规则（14 条 + 1 别名）

| 名字                            | UUID                                     | 对应 Checker              | 说明                       |
|--------------------------------|------------------------------------------|-------------------------|----------------------------|
| `NULL_POINTER_DEREFERENCE`     | `7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b`   | NullPtrDereferenceChecker | 已知 NULL 解引用              |
| `USE_AFTER_FREE`               | `9d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a`   | UseAfterFreeChecker     | 释放后使用                    |
| `DOUBLE_FREE`                  | `5a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d`   | DoubleFreeChecker       | 双重释放                    |
| `MEMORY_LEAK`                  | `3c4d5e6f-7a8b-9c0d-1e2f-3a4b5c6d7e8f`   | MemoryLeakChecker       | 内存泄漏                    |
| `INTEGER_OVERFLOW`             | `1e2f3a4b-5c6d-7e8f-9a0b-1c2d3e4f5a6b`   | IntegerOverflowChecker  | CWE-190/191 整数溢出        |
| `DIVIDE_BY_ZERO`               | `8f9a0b1c-2d3e-4f5a-6b7c-8d9e0f1a2b3c`   | DivideByZeroChecker     | CWE-369 除零                |
| `BUFFER_OVERFLOW`              | `6a7b8c9d-0e1f-2a3b-4c5d-6e7f8a9b0c1d`   | OutOfBoundsChecker      | CWE-121/122/124/126/127 缓冲 |
| `TAINT`                        | `4b5c6d7e-8f9a-0b1c-2d3e-4f5a6b7c8d9e`   | TaintChecker            | 通用污染传播                  |
| `UNCHECKED_RETURN`             | `2c3d4e5f-6a7b-8c9d-0e1f-2a3b4c5d6e7f`   | UncheckedReturnChecker  | CWE-252/253 返回值未检查     |
| `UNINITIALIZED_READ`           | `0d1e2f3a-4b5c-6d7e-8f9a-0b1c2d3e4f5a`   | UninitializedReadChecker| CWE-457 未初始化读           |
| `DANGEROUS_FUNCTION`           | `9e0f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b`   | DangerousFunctionChecker| CWE-676 危险函数            |
| `WEAK_CRYPTO`                  | `7b8c9d0e-1f2a-3b4c-5d6e-7f8a9b0c1d2e`   | WeakCryptoChecker       | CWE-327 弱加密              |
| `FREE_NON_HEAP`                | `5c6d7e8f-9a0b-1c2d-3e4f-5a6b7c8d9e0f`   | FreeNonHeapChecker      | CWE-590 释放非堆内存         |
| `HARDCODED_CREDENTIAL`         | `3d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a`   | HardcodedCredentialChecker| CWE-798 硬编码凭证         |
| `RETURN_STACK_ADDRESS`         | `1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d`   | ReturnStackAddressChecker| CWE-562 返回栈地址        |
| `OUT_OF_BOUNDS` *(别名)*       | *(等同 BUFFER_OVERFLOW)*                  | —                       | 人类友好别名                  |

### 列出所有规则

```bash
fathom-scan --help   # 在 usage 末尾能看到 NAME_OR_UUID 提示
# 更详细列表请用：
fathom-scan --input . --output rules.json --aggregate-json --no-cache
# 报告里 `rules` 段会列出本次跑了哪些规则（name + description + severity + tags）
```

---

## 报告格式

### 1. NDJSON 流（默认，CI 友好）

每行一个 JSON 对象，包括：

```json
{"type":"rule","uuid":"7c2b3a8e-...","name":"NULL_POINTER_DEREFERENCE","severity":"HIGH","description":"...","tags":["CWE-476"]}
{"type":"finding","ruleId":"7c2b3a8e-...","ruleName":"NULL_POINTER_DEREFERENCE","severity":"HIGH","type":"VULNERABILITY","message":"Dereference of 'p' that is known to be null.","location":{"filePath":"/abs/path.c","startLine":42,"startColumn":9,"endLine":42,"endColumn":18,"kind":"sink"},"function":"bad","sourceFile":"/abs/path.c","flows":[{"locations":[{"kind":"source","filePath":"/abs/path.c","line":38,"message":"calloc returns NULL"},{"kind":"passthrough","filePath":"/abs/path.c","line":39,"message":"assigned to p"},{"kind":"sink","filePath":"/abs/path.c","line":42,"message":"if (p) *p = ..."}]}]}
{"type":"summary","findings":1,"files":1,"elapsedMs":1234}
```

> `flows[*].locations[]` 是数据流规则的核心——**从 source 到 sink 的完整路径**。这是 R113 强制要求；style 规则（无数据流）的 flows 为空数组。

### 2. aggregate JSON（聚合模式）

单 JSON 文档：

```json
{
  "schemaVersion": "1.0",
  "rules": {
    "7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b": {
      "name": "NULL_POINTER_DEREFERENCE",
      "severity": "HIGH",
      "description": "...",
      "tags": ["CWE-476"]
    }
  },
  "issues": [
    {
      "ruleId": "7c2b3a8e-...",
      "ruleName": "NULL_POINTER_DEREFERENCE",
      "severity": "HIGH",
      "type": "VULNERABILITY",
      "message": "...",
      "location": { ... },
      "function": "bad",
      "sourceFile": "/abs/path.c",
      "flows": [ ... ]
    }
  ],
  "summary": {
    "findings": 1,
    "files": 1,
    "elapsedMs": 1234
  }
}
```

### 3. 流模式 vs 聚合模式

| 模式     | 何时用                                                                |
|---------|----------------------------------------------------------------------|
| NDJSON   | 大型项目（> 100k findings）、管道消费、CI 增量处理                            |
| aggregate| 小型项目（< 100k findings）、需要一次 parse 完再读、SARIF 转换器吃单文档         |

切换：

```bash
fathom-scan -o report.ndjson        # 自动 NDJSON
fathom-scan -o report.json          # 自动 aggregate
fathom-scan -o report.bin --aggregate-json   # 强制 aggregate
fathom-scan -o report.json --no-pretty       # 紧凑 aggregate
```

---

## 缓存机制

`TacCache` 把每个 TU 的 TAC 程序（已序列化的 `TacProgram` 对象）存到磁盘 cache 目录：

- **Key**：源文本的 SHA-256
- **格式**：Java `ObjectOutputStream`（`TacProgram` 实现了 `Serializable`）
- **版本**：每个 cache 文件带 `CACHE_VERSION` 头，未来 schema 改动直接 `bump`，旧 cache 自动失效
- **位置**：默认 `./.fathom-cache`；CI 上用 `--cache $RUNNER_TEMP/fathom-cache`

```bash
# 第一次跑（miss）
fathom-scan -c fathom.yaml       # 5.2 秒，cache writes=137

# 第二次跑（hit）
fathom-scan -c fathom.yaml       # 0.8 秒，cache hits=137
```

### 关闭缓存（调试用）

```bash
fathom-scan --no-cache -c fathom.yaml
```

### 强制失效

```bash
mavis-trash .fathom-cache
```

---

## 并行流水线

R113 引入 3 个并行档位：

| 阶段              | 开关                                  | 实现                                     |
|------------------|--------------------------------------|------------------------------------------|
| **CDT AST 解析** | `ParseOptions.parallel()` 默认开      | ForkJoinPool sized to `# CPUs`            |
| **TAC 生成 + 缓存** | `--parallel N` / `parallelism: N`   | `Executors.newFixedThreadPool(N)`         |
| **DFA 分析**     | `--parallel N`（R113+ 准备按函数切）    | 当前单线程，per-function 切分是 R114+ 计划 |

```bash
# 8 核机器跑大型项目
fathom-scan -p 8 -c fathom.yaml

# 让线程数随 CPU 自动（默认）
fathom-scan -c fathom.yaml

# 单核调试
fathom-scan -p 1 -c fathom.yaml --fail-on-parse-error
```

---

## 常见用法

### 1. 本地审查（编辑器集成）

```bash
# 快速检查当前文件
fathom-scan --std c++17 -r USE_AFTER_FREE -r MEMORY_LEAK -r NULL_POINTER_DEREFERENCE \
            -o /tmp/scan.ndjson ./src
cat /tmp/scan.ndjson | jq -r 'select(.type=="finding") | "\(.location.filePath):\(.location.startLine): \(.message)"'
```

### 2. CI 卡点（fail on any HIGH/CRITICAL）

```bash
fathom-scan -c .fathom-ci.yaml -o report.ndjson src/
COUNT=$(grep -c '"type":"finding"' report.ndjson || true)
HIGH=$(grep -c '"severity":"HIGH"' report.ndjson || true)
CRIT=$(grep -c '"severity":"CRITICAL"' report.ndjson || true)
if [ "$((HIGH + CRIT))" -gt 0 ]; then
  echo "::error::found $((HIGH + CRIT)) HIGH+CRITICAL findings"
  exit 1
fi
```

### 3. baseline 差分（增量审查）

```bash
# 在 main 分支上生成 baseline
git checkout main
fathom-scan -c fathom.yaml -o baseline.ndjson

# 在 feature 分支上生成当前报告
git checkout feature/my-change
fathom-scan -c fathom.yaml -o current.ndjson

# diff
diff <(jq -S . baseline.ndjson) <(jq -S . current.ndjson)
```

### 4. SARIF 转换（用 jq 简单做）

```bash
fathom-scan -o report.ndjson -c fathom.yaml
# SARIF v2.1.0 转换留给 sarif-cli 之类的下游工具；NDJSON 已经包含 SARIF 风格字段名
```

### 5. 跨平台项目（32-bit target）

```yaml
# fathom-32bit.yaml
macros:
  SIZE_LONG: "4"           # 强制 long 是 4 字节
  SIZE_INT: "4"
includes:
  - /opt/cross-target/include
parser:
  languageStandard: gnu99
```

```bash
fathom-scan -c fathom-32bit.yaml
```

### 6. 大型 monorepo 的分片扫描

```bash
# 按模块分片
fathom-scan src/module-a/ -o shard-a.ndjson
fathom-scan src/module-b/ -o shard-b.ndjson
# 合并
cat shard-a.ndjson shard-b.ndjson > full.ndjson
```

---

## 退出码与故障排查

| 退出码 | 含义                                                                       |
|-------|---------------------------------------------------------------------------|
| 0     | 至少一个 TU 成功扫描（**有 finding 不算失败**；看 JSON `summary.findings`）   |
| 1     | 输入/输出/配置问题（路径找不到、YAML 解析失败、参数错误）                        |
| 2     | per-checker 错误严重到中止（解析阶段崩溃、cache 不可写）                       |

常见问题：

| 症状                                         | 排查                                                            |
|--------------------------------------------|----------------------------------------------------------------|
| `unknown rule: XXX`                        | `--rule` 拼写错；用 `--rule <UUID>` 重试；或用 `fathom.yaml` 查表 |
| 报告里 `flows` 是空数组                     | checker 还没接 R113 的 `PathLocation` 协议，老 checker 行为     |
| TAC cache 失效                              | `mavis-trash .fathom-cache`；或升 CACHE_VERSION 后旧文件被忽略     |
| 单文件跑找不到头                              | 加 `--include PATH`；或关 `--no-builtin-headers` 后手动加 `-I`    |
| 卡在 TAC 阶段                                | 看 stderr 进度条；超大 TU 拆模块；或 `-p 1 --fail-on-parse-error` |
| `parse failed: ...`                         | 解析器报错；加 `--include` / `--define` 让预处理过               |

---

## 扩展点

R113 的设计目标之一是**让外部规则可以挂载**。预留了 3 个扩展位：

### 1. 内部规则自定义

最直接：在 `fathom-dfa/.../checkers/` 下加一个 `MyChecker implements Checker`，然后在 `fathom-dfa/.../rule/RuleRegistry.Builtins` 注册一个 UUID。

```java
// 1. 实现 Checker
public final class MyChecker implements Checker {
    @Override public String id() { return "MY_RULE"; }
    @Override public String description() { return "..."; }
    @Override public Set<Severity> severities() { return Set.of(Severity.MEDIUM); }
    @Override public List<Finding> check(...) { ... }
}

// 2. 在 RuleRegistry.Builtins 加 UUID
public static final UUID MY_RULE = UUID.fromString("...");
```

### 2. 外部规则（ServiceLoader，R114+）

`RuleRegistry.viaServiceLoader()` 已经预留。等 R114 给出 `META-INF/services/io.github.maijunsec.fathom.dfa.rule.RuleDef` 的 SPI 文件后，外部 jar 放进 classpath 即可自动发现。

### 3. 自定义输出后端

`NdjsonEmitter` 是当前唯一输出。R114+ 会拆出 `OutputBackend` SPI，允许写 SARIF backend、IDE LSP backend、HTML backend。

---

## 相关文档

- `docs/ANALYSIS-DESIGN.md` — 整体分析引擎设计
- `fathom-dfa/docs/R108-TAC-CONST-FOLD-2026-07-25.md` — R108 TAC 常量折叠
- `fathom-dfa/docs/R109-Z3-BV64-2026-07-25.md` — R109 Z3 64-bit 路径
- `fathom-dfa/docs/R110-PRISCN-BUILTIN-2026-07-25.md` — R110 PRId/SCNd builtin
- `fathom-dfa/docs/R111-OVERFLOW-CONST-FOLD-2026-07-25.md` — R111 PLUS wrap 修复
- `fathom-dfa/docs/R112-AST-PROBLEM-STRIP-2026-07-25.md` — R112 CDT AST 清理
