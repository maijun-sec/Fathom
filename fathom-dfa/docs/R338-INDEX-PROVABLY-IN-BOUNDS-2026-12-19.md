# R338 下标可证在界内

## 1. 这一轮改了什么

### 1.1 起点：普查表

R338 先做了一件以前没做过的事：**一个通用的家族普查**（`tmp/r338/census.py`）：
把**全注册表**在每个家族的一小撮文件上跑一遍，按**函数名分侧**计数
（名字里带 `bad` 的算坏侧，带 `good` 的算好侧）。

```powershell
python tmp\r338\census.py tmp\r338\cp_old <family-dir> ... tag=old
```

第一轮普查（8 个家族，各 6 文件，变体感知）里，最刺眼的一行是：

| 家族 | `BufferBoundsNarrow` | `OutOfBoundsReadNarrow` | `OutOfBoundsWriteNarrow` |
|---|---|---|---|
| CWE-126 缓冲越界读 | TP=6 **FP=6** | TP=6 **FP=6** | TP=6 **FP=6** |
| CWE-127 缓冲越界读（低） | TP=6 **FP=6** | TP=4 **FP=6** | TP=4 **FP=6** |

⇒ **每个文件的好侧都被报**，而且是**三条规则同时报** ⇒ 这三条规则问的是
**同一个问题**，各有各的答案 ⇒ 本轮做它。

### 1.2 三条规则问的是同一个问题

| 规则 | 原来的问法 | 缺什么 |
|---|---|---|
| `BufferBoundsNarrow`（CWE-119/121/122） | 「下标是变量吗？」 | 完全不谈**界** |
| `OutOfBoundsReadNarrow`（CWE-125） | 「下标不是本块的常量、且前驱没有单个比较守卫？」 | 只认**一个比较**、只认**本块** |
| `OutOfBoundsWriteNarrow`（CWE-787） | 同上（另一份拷贝） | 同上 |

好侧保护自己的办法有**两种**，两条规则都不认：

| 好侧 | 形状 | 坏侧 |
|---|---|---|
| `goodG2B` | `data = 7;`（**常量**，在另一个块里） | `data = atoi(inputBuffer);` |
| `goodB2G` | `if (data >= 0 && data < 10)`（**合成的上界**） | `if (data >= 0)` |

### 1.3 改法：一个读取器

新增 `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/IndexBounds.java`：
**「这个下标可证在界内吗？」** 由两个事实回答：

**（a）路径条件** —— CFG 上的前向数据流：

* 每条边带着**这条边上成立**的事实；
* 一个块的事实 = 它**每一条入边**的事实的**交集**（只在一条路径上成立的事
  实，不是这个块的事实）；
* 一个分支在**真边**给出条件的**事实**，在**假边**给出**取反**的事实。

**短路 `&&` 在 IR 里是一个 phi**，而 phi 的 incoming 带着**前驱的标签**：
真边上 phi 的值是真的 ⇒ 它取的那个 incoming 只能是**可能为真**的那些 ⇒
只有一个候选可能为真时，就知道函数是从**哪条边**进来的 ⇒ 连那条边的
事实一起带上。

**（b）下标自己的值** —— 顺着 SSA 的 def 链**跨块**走：
`data = 7;` 在前一个块里，它**仍然是**访问处的下标值。
一个版本有**两个定义**时，这个版本**不带任何事实**（前端没给出值）。

```java
// 三条规则现在问的是同一个读取器
if (indexBounds.provenInBounds(idx, base, block)) {
    return false;                 // 可证在界内 ⇒ 不报
}
```

读取器是**函数的属性**，不是规则的属性 ⇒ 它放在 run 的共享持有者
（`analyze/pointer/ProgramTables`）里，**三条规则共用一份**。

⚠️ **一轮里的所有事实必须来自同一轮的块事实**：边的**事实**依赖本轮的块事实，
phi 的事实依赖前驱的边事实 ⇒ 读**上一轮**的边表会**提前一轮收敛**，
迟到一轮的下界就永远不来。

---

## 2. 缺口与边界

### 2.1 本轮**没有**解决的

| 形状 | 为什么本轮不做 |
|---|---|
| 好侧的下标是 `recv(...)` 的返回值 | 索引上界来自**调用摘要**（`recv` 的长度参数）⇒ 另一轮 |
| 跨函数的常量下标（`goodG2BSink(7)`） | 需要**过程间常量传播** ⇒ 另一轮 |
| C++ 变体（`cpp_CWE129_connect_socket_*`） | 好侧形状不同 ⇒ 同上两条 |
| 下标是**指针算术**的结果 | 「一步」与「元素下标」的约定不同 ⇒ 另一轮 |

### 2.2 护栏

* **上界要真的有上界**：`data >= 0` 只有**下界** ⇒ 仍然报。
* **下界也要真的有下界**：`data < 10` 只有上界 ⇒ 仍然报（可能是负数）。
* **常量要真的装得下**：`data = 20` 对 `buffer[10]` ⇒ 仍然报。
* **数组长度未知**（指针形参）⇒ 什么都证明不了 ⇒ 仍然报。

---

## 3. 测量

### 3.1 家族普查（30 文件 / 5 家族，两侧）

按**规则**逐条对比（旧侧 HEAD `6cedd1b` / 新侧工作树）：

| 规则 | 新增 | 去掉 |
|---|---|---|
| `BufferBoundsNarrow` | **0** | **12** |
| `OutOfBoundsReadNarrow` | **0** | **28** |
| `OutOfBoundsWriteNarrow` | **0** | **28** |

⇒ **去掉 68 条，新增 0 条**；去掉的那 68 条**全部**落在**好侧**函数上
（坏侧的条数**逐文件相同**）。

### 3.2 矩阵（第二十五版，4 格 / 8 例）

矩阵：**202 格**（第二十五版新增 4 格 / 8 例）。

| 格 | 报告半边 | 安静半边 | 旧侧 |
|---|---|---|---|
| `c125-r338-guard-upper-bound` | 2 ✔ | 0 ✔ | ✘ |
| `c125-r338-constant-index` | 2 ✔ | 0 ✔ | ✘ |
| `c119-r338-guard-upper-bound` | 1 ✔ | 0 ✔ | ✘ |
| `c787-r338-guard-upper-bound` | 2 ✔ | 0 ✔ | ✘ |

每一格的安静半边都是**报告半边的孪生**：同样的代码，只改**上界**或
**常量**。

### 3.3 单元测试

新增 `IndexBoundsTest`（**6** 条）：常量在界内、常量装不下、`&&` 的上界、
只有下界、守卫的另一侧（取反）、长度未知。

### 3.4 旧侧构造与模块套件

这一轮改了 **3 个检查器 + 1 个共享持有器**，IR 没动 ⇒ 旧侧是 **HEAD 的
那四个文件**编进新树的副本；两棵树的 class 差异 **7 个**，
`build_old_side.py` 会核对。

| | 找到 | 跳过 | 成功 | 失败 |
|---|---|---|---|---|
| 新侧（工作树） | 2406 | 3 | 2400 | 0 |
| 旧侧（HEAD `6cedd1b`） | 2406 | 3 | 2395 | 5 |

### 3.5 语料抽样（20 文件，变体感知）

files scanned: 20
  MOVED CWE121_1_CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_01.c (CWE121): old=47 new=38
  MOVED CWE121_3_CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_22b.c (CWE121): old=32 new=22
  MOVED CWE121_5_CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_51b.c (CWE121): old=24 new=19
  MOVED CWE126_6_CWE126_Buffer_Overread__CWE129_connect_socket_01.c (CWE126): old=47 new=38
  MOVED CWE126_7_CWE126_Buffer_Overread__CWE129_connect_socket_22b.c (CWE126): old=32 new=22
  MOVED CWE126_8_CWE126_Buffer_Overread__CWE129_connect_socket_51b.c (CWE126): old=24 new=19
  MOVED CWE127_10_CWE127_Buffer_Underread__CWE839_connect_socket_01.c (CWE127): old=37 new=32
  MOVED CWE127_11_CWE127_Buffer_Underread__CWE839_connect_socket_22b.c (CWE127): old=20 new=10
  MOVED CWE127_12_CWE127_Buffer_Underread__CWE839_connect_socket_51b.c (CWE127): old=12 new=7
  findings: old=476 new=408
  by finding (file + message): added=0 removed=68

### 3.6 mini-case 库存与门禁

suite: tests=974 failures=0 errors=0 skipped=0
  cases                    940
  as-expected              903
  known-gaps               30
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved

### 3.7 全仓编译

[INFO] BUILD SUCCESS

---

## 4. 下一轮的靶子

1. **`recv`/`read` 的长度参数给下标一个上界**：`inputBuffer[recvResult]`
   里的 `recvResult` 上界是 `recv` 的第三个参数 ⇒ 需要**调用摘要**。
2. **跨函数的常量下标**：好侧把 `7` 传给 sink 函数 ⇒ 过程间常量传播。
3. **删掉三条窄侧规则里与 `IndexBounds` 重复的旧机制**
   （S1 / S1.5 / S2 / S2.5 / S3 各一份拷贝）⇒ 单独一轮，带自己的测量。
4. CWE-191 下溢召回（`IntegerOverflowNarrow` 在该家族 TP=0）、
   CWE-761 `FreeNonHeap` 召回（TP=1）、CWE-404/775 资源泄漏能力（现在**没有**）。
5. `wmemcpy` 的元素计数、前端 `sizeof(<指针类型>)` 标记、宽侧地方模型、
   资源泄漏、并发、MISRA、符号执行、性能。
