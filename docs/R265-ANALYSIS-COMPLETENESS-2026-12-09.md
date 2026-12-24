# R265：报告带上「这次扫描做了什么、没做什么」

日期：2026-12-09
相关：[R264 路径上的消毒/守卫工具](R264-SANITIZER-TOOL-2026-12-09.md)

---

## 1. 为什么要加这条通道

一句话的报告读者会把「**没发现问题**」当成「**代码是干净的**」。
这两句话只有在分析真的把该看的都看过了的时候才是一回事。
如果某个文件没解析成功、某个阶段被砍掉、某个构造分析器根本没有建模，
那么「没发现问题」这句话是**错的**——而且是**静默地错**，这是最糟的错法。

Plumb（同一套架构的另一个实现）在报告里为此留了一条独立通道：
「完整性」不是一条发现（发现是对代码的断言），而是对**分析本身**的断言，
它单独一路走。

Fathom 这边缺这条通道，而且缺得具体：

* **TAC 明明记下了降级。** 翻译器遇到只能部分翻译的构造时，会发一条
  `// degraded: ...` 注释（`TacBuilderContext.emitDegradation`）。
  这些注释**只活在 IR 里** ⇒ 一个形状没被建模的文件，和一个被完整建模的文件，
  报告长得一模一样。
* **扫描阶段的失败只进日志。** 解析失败、TAC 阶段出错，都只 `log.println` 一句，
  报告里一个字都没有。

⇒ 于是「这份报告没发现问题」这句话，在 Fathom 里是**不可核对的**。

---

## 2. 落地

### 2.1 值类型：`reporter/ScanCompleteness`

```java
public final class ScanCompleteness {
    public static ScanCompleteness allComplete();
    public void note(String note);
    public void note(String what, long count);
    public boolean complete();     // 没有 note 就是完整
    public List<String> notes();
    public String summary();
}
```

方向是单向的：**完整性说明只能让报告更谨慎，永远不能用来声称代码是安全的。**

### 2.2 输出后端

`OutputBackend` 多一个 `setCompleteness(ScanCompleteness)`（默认空实现，
没有地方放的后端可以忽略）。两个后端都实现了它：

* **NDJSON / 聚合 JSON**：写在 `summary` 记录里 ——
  `"summary": { ..., "completeness": {"complete": false, "notes": ["..."]} }`
* **SARIF**：写在 run 的属性袋里 ——
  `"runs": [ { ..., "properties": {"completeness": {...}} } ]`

**即使扫描是完整的，这个键也在。** 读者看到「没有 completeness 键」时，
无法区分「没发现问题」和「报告没说话」—— 而这条通道存在的全部意义
就是让这两句话不同。

文档布局没变：NDJSON 仍是「一条 rules 前言 + 一条发现一行 + 一条 summary 后言」，
SARIF 仍是同一个 run 对象多一个属性袋 ⇒ 现有的消费方不受影响。

### 2.3 扫描侧收集什么

`ScanRunner` 现在往通道里放：

| 记什么 | 什么时候 |
|---|---|
| 翻译单元解析失败的数量 | CDT 与 clang 两个前端各一处 |
| 降到 TAC 阶段失败的文件数 | TAC 阶段收尾 |
| **TAC 建模不了的构造数** | 扫完 store 里所有 `degraded:` 注释 |
| clang 解析阶段整体失败 | 异常路径 |

第三条是这一轮最实的一条：**它把 TAC 一直记着、却从来没出过门的降级
变成了报告里的一句话。**

---

## 3. 测试

`fathom-main/src/test/java/io/github/maijunsec/fathom/scan/output/CompletenessChannelTest.java`（4 项）：

1. NDJSON 的 summary 带着完整性记录，完整时 `complete=true` 且没有 note；
2. 有 note 时 `complete=false`，note 里带数量；
3. 聚合 JSON 的 summary 也带；
4. SARIF 的 run 带属性袋。

已有的输出层测试（`NdjsonEmitterFlowTest` / `SarifEmitterTest`，13 项）一起跑，
全绿 ⇒ 加这个键没有打破既有格式。

---

## 4. 本轮没有做的

* **把 note 做成机器可读的分类**（现在是自由文本）。
* **把完整性接进退出码**：现在「扫描不完整」只出现在报告里，不影响 `ScanMain`
  的返回码。
* **每个文件的降级明细进报告**：现在只有总数和文件数。
  逐条列出来会很长，但那是「哪个文件、哪个构造没建模」的问题，
  下一步可以放进 TAC 缓存旁边的 sidecar。
