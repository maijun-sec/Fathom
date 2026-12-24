# 在当前 Windows 环境手动安装 Z3 4.13.4 给 fathom-dfa

## 背景

`fathom-dfa` 的 Z3 集成通过反射调用 `com.microsoft.z3.Context` 的实例方法（`MkBV / MkSolver / MkEq / MkBVULT / MkNot` 等），z3 jar 不可用时 `Z3Solver.probeAvailable()` 返回 `false`，整个引擎走 `LocalSolver` fallback 路径。

本仓库当前 *没有把 z3 列为硬依赖 *——这是有意为之，避免在 z3 jar 拿不到的 CI 环境里编译失败。把 z3 装上即可让 Fathom-dfa 真正跑 z3 路径。

## 三种装法（任选其一即可）

### 方案 1：从 GitHub releases 下载 z3-4.13.4-x64-win.zip（推荐）

```
https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-win.zip
```

解包后里面含：
- `bin/Microsoft.Z3.dll` — Windows native
- `lib/com.microsoft.z3.jar` — Java binding
- `lib/Microsoft.Z3.deps.json` — 依赖描述

用 `mvn install:install-file` 把 jar 装进本地 repo（aliyun / central 都没有这个 jar，必须手动）：

```bash
mvn install:install-file -Dfile=lib/com.microsoft.z3.jar -DgroupId=com.microsoft.z3 -DartifactId=z3 -Dversion=4.13.4 -Dpackaging=jar
```

注意：运行时还需要把 `bin/Microsoft.Z3.dll` 拷到 `java.library.path`（`PATH` 包含 z3 bin 目录，或在 JVM 启动时 `-Djava.library.path=D:\tools\z3-4.13.4-x64-win\bin`）。

最后在 `fathom-dfa/pom.xml` 加依赖：

```xml
<dependency>
  <groupId>com.microsoft.z3</groupId>
  <artifactId>z3</artifactId>
  <version>4.13.4</version>
</dependency>
```

`mvn -pl fathom-dfa test-compile` 通过后，`Z3SolverTest` 不再 skip；`mvn -pl fathom-dfa -Dtest=JulietTestRunner test` 看到真正的 Z3 路径。

### 方案 2：z3-turnkey（更省事，单一 jar）

z3-turnkey 是 community 维护的 jar + native 全打包 版本， *不需要 *单独拿 native dll。下载：

```
https://github.com/sergey-melnychuk/z3-turnkey/releases
```

下载 `z3-turnkey-1.0.0.jar`（自带 win-x64 native）：

```bash
mvn install:install-file -Dfile=z3-turnkey-1.0.0.jar -DgroupId>com.github.sergey-melnychuk -DartifactId=z3-turnkey -Dversion=1.0.0 -Dpackaging=jar
```

然后 `Z3Solver` 的反射代码仍然适用（`com.microsoft.z3.Context` 在 turnkey jar 里也可用）。

### 方案 3：换用 CVC5 / SMTInterpol

如果 z3 在 Windows + 镜像环境都拿不到，可以改用 SMT solver：

- **SMTInterpol**（纯 Java，开源，jar 在 Maven Central）：
  - `edu.kit:it.smtinterpol:smtinterpol`
  - API 是 Java 风格 `SMTSolver`，不是 z3 的反 SMT 风格；改写 `Z3Solver` 内部对换 API，工作量大约 1-2 天。
- **CVC5**：cvc5 在 Maven Central 还没有官方的 Java binding（`io.github.cvc5:cvc5` 是 community 维护），API 与 z3 接近，但 `Context` 不是 z3 那种 reflection-friendly 设计。

## 怎么验证装上后真的有用

1. 跑 `mvn -pl fathom-dfa -Dtest=Z3SolverTest test`：
   - 装上后 `Z3Solver.isAvailable()` 返 `true`，`probeAvailable()` 不再 skip。
2. 跑 `mvn -pl fathom-dfa -Dtest=JulietTestRunner test`：
   - CWE-476 `unknown` 类别的 120 个 goodB2G FP 应当下降到接近 0。
   - 整体 Precision 应当从 50% 升到接近 100%（因为 FP=0 保留 TP=234）。
3. 看 `target/surefire-reports/TEST-juliet.checkers.io.github.maijunsec.fathom.dfa.JulietTestRunner.xml`：
   - `TP / FP / FN` 行与 z3 装上之前不同。

## 当前 LocalSolver 路径下不能覆盖的 Juliet FP 场景

如果 z3 装不上，仍然有以下 LocalSolver 路径限制：
- `unknown` 类别的 120 个 goodB2G FP：`LocalSolver` 不能跨独立变量证是 UNSAT（`data == 0 − goodB2GGlobal == 0` 在 BV32 里是真可满足的）。
- 要消掉这部分 FP，**必须**真 z3 路径。
- `binary_` / `deref_after_` / `null_check_after_` 的 18 个 FP 来自 `safeByBlock` 把 `p` 加进 safe，但 BITAND 复合条件（`if (p != 0) & (p->x == 5)`）不该视作 short-circuit guard——需要在 `SafeVarAnalysis.extractNonNullFromCheck` 拒绝 BITAND 模式（v2.6 已记录 故意不接受 BITAND"但实际仍然接受，这是另一个独立 bug，需要后续修）。

## 总结

代码侧（`Z3Solver` / `TacToZ3` / `SymbolicInterpreter` / `LocalSolver`）已经为真 z3 路径准备好；当前缺的是 z3 jar 装入本地 Maven repo + 把 native dll 放进 `java.library.path`。
