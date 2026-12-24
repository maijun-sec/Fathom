# R316：多级共同祖先的释放顺序 + 能力矩阵第三版

> 日期：2026-12-18
> 上一轮：`docs/R315-CROSS-TU-RELEASE-ORDER-2026-12-18.md`

---

## 1. 这一轮修什么

R315 把文件作用域对象的**释放顺序**变成了全程序的了，并且回答了*两次释放谁先谁后*。
它问的三个来源是：同一个函数（指令下标）、调用图（谁可达谁）、**共同调用方**（一个函数同时调用两者）。

第三种形状假设了一个程序并不总有的前提：**两个释放函数有一个共同的调用方**。
程序完全可以不是这样：

```
driver ──► mid_left  ──► left  ──► free(global)
        └─► mid_right ──► right ──► free(global)
```

`left` 和 `right` 的共同调用方只有各自的那一层中转（`mid_left` / `mid_right`），
它们没有共同调用方；两条链在 `driver` 才相遇，而 `driver` 是两条链的**共同祖先**。

R316 之前，这一对的顺序是 `UNKNOWN`，落到检查器的确定性兜底 `isLaterById` 上：
按函数**名字**排序取后一个。名字排序不是程序的顺序，于是：

| 形状 | R315 之前 | 应当 |
|---|---|---|
| 两条链顺序调用 | 报在**先**释放的那个上（字母序靠后的那个） | 报在**后**释放的那个上 |
| 两条链在互斥分支里 | **报了**（程序根本产生不了这个双重释放） | 不报 |

本轮补上第四个顺序来源——**共同祖先**——并把互斥判定一起搬上去。

---

## 2. 根因与修法

### 2.1 顺序从哪来

R316 之前三个来源答不上时就是 `UNKNOWN`，然后 `DoubleFreeChecker.isSecondReleaseOf`
落到 `isLaterById`：按 `function().symbol()` 再 `namespace()` 再指令下标排序取后一个。
**这是确定性的取舍，不是对运行时顺序的断言**——而字母序与程序顺序无关。

**修法**（`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FileScopeReleases.java`）：

- 新增 `orderByCommonAncestor(a, b)`：找**同时可达**两个释放函数的函数里**最近**的那些；
- 新增 `ancestorDistances(seed)`：从种子向上 BFS，记录每个「能到达它的函数」的距离（几跳）；
  上溯深度封顶 `MAX_ANCESTOR_DEPTH = 6`（调用方的调用方通常就是整个程序，再往上没有信息量）；
- 新增 `callIndexesLeadingTo(caller, target)`：调用方里**能到达目标**的调用点下标
  （不是「直接调用目标」——中间隔一层也算，因为释放发生在那次调用的内部）；
- `orderInCommonCaller` 改成接收两组下标，直接调用方与共同祖先两条路共用同一段判定。

### 2.2 为什么只问最近的共同祖先

再往上的祖先看见的是**更宽的门**：它可能两次调用同一个中转，也可能用两条不同的路径
到达同一个释放函数——它对顺序的说法更弱。最近的共同祖先才是把两次释放看成两次独立调用的那个。

### 2.3 互斥判定跟着搬上来

R315 的互斥判定（两个调用点在互斥分支里 ⇒ 两次释放永不同时发生）本来就在共同调用方这一层。
距离一远，两条链就落到了两个不同的调用方身上，分支看不见了，于是报了一个程序产生不了的缺陷。

共同祖先这一层把同一个判定用在了**链相遇的地方**：两条链的调用点在 `driver` 的两个分支里 ⇒
互斥 ⇒ 不报。

---

## 3. 探针实测（先量再写断言）

三个探针跑在 HEAD（`f99b66d`）上：

**第一轮**（`tmp/r316/probe/R316Probe.java`）：

```
c134-cross-file-param        1  r316_fmt_xfile: Tainted format string flows into printf
c134-cross-file-global       1  r316_fmt_global
c36-cross-file-param         1  r316_path_xfile: Tainted value flows into fopen
c36-cross-file-global        1  r316_path_global
c415-domain-release-state    1  r316_df_domain_bad: FreeSink reached Freed
c415-multi-level-common-caller 1  r316_right
c415-multi-level-exclusive   1  r316_right        ← 互斥分支却仍报
c415-member-release          0
c415-element-release         0
```

**第二轮**（`R316Probe2.java`，带真正的一层中转）：

```
A-multi-level-order      1  r316_right
B-multi-level-exclusive  1  r316_right     ← 互斥分支仍报
C-member-release         0
D-element-release        0
E-direct-release         1  r316_df_direct  ← 直接形状已支持
F-member-through-return  0
```

**第三轮**（`R316Probe3.java`，**判别性**探针）——函数名故意让**字母序与程序顺序相反**：

```
A-multi-level-discriminating  1  r316_zzz_runs_first   ← 报在先跑的那个身上 ⇒ 落点由字母序兜底决定
B-multi-level-exclusive       1  r316_right            ← 互斥分支仍报
C-direct-common-caller        1  r316_aaa_runs_second  ← 直接共同调用方落点正确
```

第三轮是关键：第二轮的 `r316_left` / `r316_right` 恰好字母序与程序顺序一致，
所以「落点错了」这件事在第二轮里**看不出来**。判别性探针把它逼出来了。

> 教训：**探针的名字会决定它能不能发现问题**。两个形状在字母序上一致时，
> 兜底和正确答案给出同一个结果，于是探针「绿」了。

---

## 4. 改动清单

| 文件 | 改动 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FileScopeReleases.java` | 第四个顺序来源：共同祖先；上溯距离与「能到达目标的调用点」两个缓存；`orderInCommonCaller` 拆成直接共同调用方 + 共同祖先两条路 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R316MatrixCases.java` | 能力矩阵第三版（新增） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线第三版矩阵 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R316CrossLevelReleaseTest.java` | 行为闸门（新增） |

引擎侧只改了一个类，**没有改 TAC / IR**。

---

## 5. 能力矩阵第三版

第三版问的是程序的**路径**，而不是形状：值从写它的地方到释放它的地方怎么走，
以及同一个对象的两次释放在程序里怎么走。

| 格 | 规则 | 报告态 | 安静态 | R316 之前 |
|---|---|---|---|---|
| `c415-r316-multi-level-order` | CWE-415 | 1 条，落在 `r316_aaa_runs_second` | 0 | 落点错（落在 `r316_zzz_runs_first`） |
| `c415-r316-multi-level-exclusive` | CWE-415 | 1 条 | 0 | **安静态报了 1 条**（误报） |
| `c415-r316-member-release` | CWE-415 | 0（`KNOWN_GAP`） | 0 | 0（缺口） |
| `c415-r316-element-release` | CWE-415 | 0（`KNOWN_GAP`） | 0 | 0（缺口） |
| `c415-r316-domain-release-state` | CWE-415 | 1 条，落在 `r316_df_domain_bad` | 0 | 1（基线） |
| `c134-r316-cross-file` | CWE-134 | 1 条 | 0 | 1（基线） |
| `c134-r316-cross-file-global` | CWE-134 | 1 条 | 0 | 1（基线） |
| `c36-r316-cross-file` | CWE-36 | 1 条 | 0 | 1（基线） |
| `c36-r316-cross-file-global` | CWE-36 | 1 条 | 0 | 1（基线） |

矩阵 A/B（同一套非引擎类，两侧只差引擎）：

```
SAME 115 / CHANGED 3
  ~ c415-r316-multi-level-exclusive-quiet   old=1 @ r316_zzz_runs_first   new=0
  ~ c415-r316-multi-level-exclusive-report  old=1 @ r316_zzz_runs_first   new=1 @ r316_aaa_runs_second
  ~ c415-r316-multi-level-order-report      old=1 @ r316_zzz_runs_first   new=1 @ r316_aaa_runs_second
```

三处变化全是本轮的靶子，其余 115 格逐位相同。

---

## 6. 行为闸门

`R316CrossLevelReleaseTest`（4 例）。闸门用例只钉**本轮新增的能力**：
在旧引擎上必须红，在新引擎上必须绿。

| 例 | 旧侧 | 新侧 |
|---|---|---|
| `theSecondChainCarriesTheFinding` | 红：发现落在 `r316_zzz_runs_first` | 绿 |
| `twoReleasesInExclusiveChainsAreSilent` | 红：报了 1 条 | 绿 |
| `oneChainThatReleasesIsSilent` | 绿 | 绿 |
| `oneReleaseInTwoChainsIsSilent` | 绿 | 绿 |

实测：旧侧 4 例 2 绿 2 红，新侧 4 例 4 绿 0 红。

---

## 7. 没有修的：成员 / 元素释放

### 7.1 形状

```c
struct box { void *slot; };
void release_box(struct box *box) { free(box->slot); }   /* 被调方释放成员 */

void caller(void) {
    struct box b;
    b.slot = malloc(64);
    release_box(&b);        /* 第一次释放 */
    free(b.slot);           /* 第二次释放 —— 同一个块 */
}
```

实测：**0 条发现**（成员形状与元素形状 `free(slots[0])` 都是 0）。

### 7.2 为什么这一轮没修

不是「不知道怎么做」，而是**做之前得先解决一个上游的分歧**，而那个分歧一动就动到别的家族。

 TAC 形状（实测）：

```
被调方（成员）：  load_0 = *(box_0)            /* 解引用 */
                 field_0 = extractvalue load_0, 0   /* 取成员 0 */
                 call_0 = free_0(field_0)

被调方（元素）：  gep_0 = gep slots_0, 0
                 load_0 = *(gep_0)
                 call_0 = free_0(load_0)
```

要让两侧说到**同一个地方**，就得有一条「值在形参里的哪一步」的路径约定。
现在有**两个**读取器，约定**不一样**：

| 读取器 | 「在指针上做一步」 | 「从元素地址读」 |
|---|---|---|
| 污点侧 `TaintChecker.paramOfExpression` | 只加索引步（不加解引用） | — |
| 内存泄漏侧 `FreeNonHeapChecker.paramReads` | 加解引用 + 索引步 | 基址是数组 ⇒ 不加步；基址是指针 ⇒ **再加一次解引用** |

元素形状上，两者给出的路径不同（`[i:0]` 对 `[*, i:0, *]`），
于是「调用方自己释放 `slots[0]`」和「被调方释放 `slots[0]`」说到的地方对不上，流就静了。

按 AGENTS.md 的纪律（「一个形状一个读取器」），这里应该**把两个读取器合成一个**，
而不是写第三个。而合并意味着要改泄漏侧的读法 ⇒ 泄漏家族的语料数字会动 ⇒ 需要单独一轮。

**下一轮的靶子**：把「值在形参里的哪一步」这条路径约定收敛成一个读取器
（建议抽成 `analyze/pointer/ParamReads`，让污点侧与释放侧共用），
然后把 `MemoryOps.freedParamsOf` 的 `Level.DIRECT/DEREF` 换成**路径**，
最后让 `DoubleFreeChecker` 的释放点带上路径，比较两次释放是否在**同一个地方**。

### 7.3 这一轮的处理

两个格子写进矩阵，标成 `KNOWN_GAP`，数字是实测的 **0**。
套件的断言要求「每条规则至少有一个已知缺口」，所以缺口必须是**写下来的数字**，不是表格里的洞。

---

## 8. 测量

| 测量 | 旧侧 | 新侧 |
|---|---|---|
| 闸门用例（4 例） | 2 绿 / 2 红 | 4 绿 / 0 红 |
| 能力矩阵（118 格） | — | SAME 115 / CHANGED 3（全部是靶子） |
| `fathom-dfa` 单元套件 | 2087 found / 3 skipped / 2081 successful / **0 failed** | 2109 found / 3 skipped / 2103 successful / **0 failed** |
| 语料抽样（20 文件 / 8 家族） | 351 条 | 351 条（added=0 removed=0） |

旧侧套件的 2087 与 R315 的那一轮**逐位相同** ⇒ 这次换测量口径没有改变读数的含义。
新侧的 2109 = 2087 + 18（新矩阵格，每格两态）+ 4（新闸门例）。

语料只跑**原理上会动的家族**（CWE-415，6 个文件）加上跨家族抽样
（CWE-476 / 121 / 122 / 190 / 191 / 78 / 134，14 个文件）。
这一轮**没有跑全量语料**，口径与前几轮的全量口径**不可比**。

---

## 9. 本轮没有做的事

- **没有跑全量语料**（用户口径：只跑 ≤20 文件的自写用例 + 会动的家族）。
- **没有修成员 / 元素释放**（见 §7）。
- **没有改 IR / TAC**：本轮是纯分析侧改动，前端与 IR 一行未动。
- **没有改 Plumb 对应实现**：Plumb 没有 double-free 检查器，也没有共同调用方/共同祖先的对应实现
  （grep 无匹配），所以这一处是自研；参考的是 Plumb `PointsToSolver` 的 place 词汇
  （R302 已经把它移植成 `NullPlaces`）。
