# R341：事实随指针旅行（调用方推进过的指针，交给被调方释放）

日期：2026-12-20
上一轮：R340（`e74df12`）

## 主题

CWE-761「释放的指针不是缓冲区的开头」。本地形状（同一个函数里推进指针再释放）
从 R84 起就能报；**跨函数形状**（调用方推进指针，交给被调方释放）一直报不出来。

而这件事，代码里其实早就写好了占位 —— `FreeNonHeapChecker.offsetReleaseMessage`
的注释：

> The second shape is read from the function's own set of advanced
> variables, so it only holds for an advance that happened in THIS
> function. A pointer that was advanced by the CALLER and handed over is
> a different question - the fact has to travel with the pointer, which
> it does not do yet.

R340 用在了别处（根因是「状态表按值索引」），这一条留给本轮。

## 形状

```c
extern void *malloc(unsigned long n);
extern void free(void *p);

static void release(char *p) {
  free(p);                 /* 被调方释放它 */
}

void f(void) {
  char *data = (char *)malloc(16);
  data++;                   /* 推进：指针不再指向缓冲区开头 */
  release(data);            /* 交给被调方 */
}
```

被调方看得见「我释放了我的第 0 个参数」，看不见「这个指针已经被推进过」——
**那个事实在调用方的函数体里**。

## 修法：事实旅行，判定留在有知识的那一侧

分配**种类**（malloc / calloc / new）早就跨函数旅行了：调用方把自己实参的种类
交给被调方，被调方的参数表里就有了这个种类。本轮让「**被推进过**」这个事实
走同一条路，但**判定留在调用方**：

- **被调方的陈述**：「我释放我的第 0 个参数」（路径 = 整个参数）。
- **调用方的绑定**：「我交给你的这个实参，是我推进过的指针」。
- **判定**：两者对上 ⇒ 这一处释放的不是缓冲区开头。

这样做的理由是**域敏感**：一个 helper 被两个调用方调用，一个推进了指针、一个没有，
两个调用方得到**两个不同的判定**，只有错的那个被报出来，helper 自身不报。
如果把事实推进到被调方的参数表里（像种类那样），两个调用方的知识会被并成一条，
helper 会被误报。

落点也在调用方：缓冲区是调用方的，判定就落在拥有它的那一侧。

### 两处修改

1. **`MemoryOps.freedParamSitesOf`（共享读取器）**
   `freedParamsOf` 只回答「被调方释放了哪几个参数、参数里的哪条路径」，不回答
   **怎么释放的**。而绑定的一方需要知道：被调方是用 `free` 还是用 `delete`
   释放的 —— CWE-761 只对 `free` 成立（`delete` 一个块中间的位置是另一种弱点）。
   于是共享读取器多给一个版本，同时带上**释放点**那条指令。
   `freedParamsOf` 改成由它派生 ⇒ 两种问法不会漂移。

2. **`FreeNonHeapChecker.reportAdvancedCrossFunctionReleases`**
   绑定与报告。判定条件有四道：
   - 实参是**按值**传的（按地址传的是指针的指针，那个事实不适用）；
   - 实参的名字在这个函数**推进过的变量**集合里；
   - 实参的分配**种类**是 `MALLOC`（与本地规则同一条纪律：一条缺陷不报两次）；
   - 被调方释放的是**参数本身**（不是参数里的某个成员/元素），且释放形式是 `free`。

`CallArgRef` 多带一条**调用点指令**，报告才能落在调用方的那个调用上。

## 测量

### 矩阵两侧 A/B（432 个半格）

旧侧 = HEAD（R340）的引擎编译进新树（`MemoryOps` / `FreeNonHeapChecker`
两个 class），测试树两侧相同。逐格读，一个格子一条。

| | OLD | NEW |
| --- | --- | --- |
| `c761-r341-advanced-pointer-hands-over-report` | 0 | **1**（落在 `f`） |
| `c761-r341-advanced-pointer-one-caller-of-two-report` | 0 | **1**（落在 `advanced`） |
| 两个安静半格 | 0 | 0 |
| 其余 428 个半格 | — | 逐格相同 |

**SAME 430 / CHANGED 2**，变的两个正是本轮的靶子。第二格是域敏感那格：
发现落在**推进了指针的调用方**（`advanced`），不是 helper `release`，
也不是没推进的 `fresh`。

### 语料两侧 A/B（20 个文件 / 14 个桶 / 3 个家族）

能动的家族（按各家族 driver 自己的注册表）：CWE-761、CWE-590、CWE-762
（都是 `freeNonHeapOnly`）。抽样按 **shape × flow 铺开**，CWE-761 的 flow 54
（五文件链）也在里面。

**SAME 14 / CHANGED 0** —— 每个桶两侧逐条相同。

这不是「没测到」：**Juliet 的 CWE-761 形状里，推进发生在 sink 函数内部**
（flow 17 是 `for (; *data; data++)` 然后 `free(data)`；flow 54 的链里也是
`..._54e_badSink` 自己推进自己释放），所以语料里根本没有「调用方推进、
被调方释放」这个形状。本轮补的是**语料之外的跨过程能力**，而「零位移」证明
它没有扰动任何已经报出的东西：既没有丢真阳性，也没有多出误报。

### 模块套件与闸门

| | 结果 |
| --- | --- |
| `fathom-dfa` 套件 | 2421 找到 / 3 跳过 / **2415 成功 / 0 失败**（R340 是 2410 成功） |
| `fathom-main` 套件 | 105 找到 / 0 跳过 / **105 成功 / 0 失败** |
| mini-case 闸门 | 986 例 0 失败；cases 952（as-expected **915** / known-gaps **30** / known-false-positives **7**） |
| 闸门基线 | 948 → **952**（+4 全是 as-expected；gap 与 FP 一个没动）⇒ 复跑 **GATE PASSED** |

### 没有跑的

- **没有跑全量语料。** 抽样 20 个文件，覆盖会动的 3 个家族。

## 遗留

- **推进的判定仍然是函数级的**，不是流敏感的：这个函数里任何地方推进过
  `data`，这个函数里所有对 `data` 的推进事实都成立。本地规则本来就是这个粒度，
  本轮保持一致；流敏感的版本需要记录推进的**指令位置**并与调用点比较。
- **种类旅行与事实旅行的落点不同**：种类失配落在被调方的释放点（那里才看得见
  失配），推进事实落在调用方（那里才有知识）。同一个检查器的两条跨函数规则
  落点不同，这是有意的，但读代码的人需要知道。
- **CWE-761 的语料没有这个形状**：Juliet 的 flow 54 链里，推进发生在 sink
  函数**内部**（`for (; *data; data++) ... free(data)`），所以本轮的能力是
  语料之外的跨过程扩展。
