# R391：载体不是地方 —— 值层泄漏规则在「链上有 cast」时整体失效 ⇒ 修 CWE-401 的「分配的值被覆盖」缺口

## 一、缺口：分配的值被覆盖，引擎不报

R388 给泄漏检查器加了一条**值层**规则：名字被释放了，块却漏了 —— 那就是缺陷。
它要问的问题是「这个分配的值**丢了**没有」，而「丢了」的判据是：

> 持有这个值的**每一个地方**，后来都被一个不从它来的值覆盖了。

这条规则在一种很普通的写法上整体失效：

```c
char *data = (char *)malloc(10);   /* call_0 = malloc(10) */
                                   /* cast_0 = (char *)call_0 */
                                   /* data_0 = cast_0          */
data = getPointer();                /* data_1 = call_1 —— 值被覆盖 */
free(data);                         /* free(data_1) —— 释放的是另一个值 */
```

`malloc` 交回来的那 10 个字节再也没人释放，而名字 `data` 被释放了 ⇒ **名字层的规则闭嘴，值层的规则必须说话**。
它没有说话：旧侧上这个形状的读取器答案是 `LOST 0`（实测，`tmp/r391/probe_LostProbe.txt`）。

## 二、根因：临时量被当成了「可以丢失的地方」

旧实现把「持有这个值的任何变量」都算作**载体**（用户写的变量、cast 产生的临时量、拷贝的目标），
然后问「每个载体都被覆盖了吗」。

对**经过 cast 的值**，这个问题没有答案：

* TAC 给每个 cast 临时量起同一个基名 `cast`，用版本号区分；
* 一个函数里往往有好几个 cast（`cast_0 = (int*)0`、`cast_1 = (char*)call_1`、`cast_2 = (int*)0`……），
  它们**互不相干**，却共用一个基名；
* 于是「同名的更晚定义」这个判据，对临时量来说命中的常常是**另一个临时量**。

实测（CWE-762 `new_free_char_12.cpp` 的 `goodG2B`，旧侧）：引擎的 TAC 里

```
if_then_1:  call_1 = malloc_0(100)   cast_1 = (char*) call_1   data_2 = cast_1
                                    cast_2 = (int*) 0
if_else_2:  call_4 = malloc_0(100)   cast_3 = (char*) call_4   data_3 = cast_3
                                    cast_4 = (int*) 0
if_merge_3: data_4 = phi(data_2@…, data_3@…)   cast_5 = phi(cast_2@…, cast_4@…)
            call_9 = free_0(data_4)
```

旧规则把 `cast_1`（临时量）当成「地方」，问「`cast` 这个名字后来被覆盖了吗」，
答的是「被 `cast_2` 覆盖了」—— 而 `cast_2` 是那句 `data == NULL` 比较里的 `(int*)0`。
于是旧侧报出一条：

```
goodG2B  kind=MEMORY_LEAK  rule=MemoryLeak
         msg=Local allocation cast in goodG2B is overwritten before it is released
             (alloc family: heap); the block is lost
```

**这是误报**，而且错得明明白白：

* 名字是 `cast` —— 一个**临时量**，不是用户写的变量；
* 那块内存**没有丢**：`free_0(data_4)` 在两条臂上都跑，`data_4` 就是合并出来的那个指针；
* 「被覆盖」的那次赋值是 `data == NULL` 的比较，跟这个值毫无关系。

R388 的文档写的是 "every **place** that holds the value is overwritten"，
而实现问的是「每个**载体**」⇒ **实现与声明矛盾 ⇒ 这是 bug，不是缺功能**。

## 三、修法：地方 = 拷贝链的末端

**载体**回答「值在哪里」，**地方**回答「值在哪里被丢掉」。
两者不是同义词：

* 载体 = 任何持有这个值的变量；
* 地方 = **值不再被拷走进去**的载体 —— 拷贝链的末端，用户真正写进去的那个槽位。

被继续拷贝的那些是**路上的临时量**：值在它手里还要再拷一次，所以它不是「可以丢掉值的地方」。
只有末端才是地方。

于是 `LostAllocations` 的两个问题改问地方：

* 「哪一次赋值丢了这个值？」—— 在**地方**里找覆盖（`overwriteOf`）；
* 「这个值还被人拿着吗？」—— **地方**里每一个都被覆盖才算丢（`allOverwritten`）。

而「释放过没有」「逃逸了没有」这两个问题仍然问**全部载体** —— 释放的是任何一个载体，
都算这个值被释放过。

改动：`LostAllocations.carriersOf` 现在返回一条记录（`all` = 全部载体，`places` = 拷贝链末端），
新增的 `places` 由已有的 `copiedFrom` 集合算出（链末端 = 不再被拷走进去的那些载体）。
其余逻辑不变。

## 四、为什么这是修 bug 而不是加能力

新规则报告的集合是旧规则的**超集减去两类假象**：

* 旧规则只有在「每个载体都被覆盖」时才报告 ⇒ 临时量必须也被覆盖才有话说；
  而临时量被覆盖这件事，在 TAC 的基名复用下毫无意义 ⇒ 旧规则要么沉默，要么胡说。
* 新规则只看地方 ⇒ 地方被覆盖 ⇒ 就是真的丢了值（**新增真阳性**）；
  地方没被覆盖 ⇒ 值还有人拿着（**去掉误报**）。

两条判据的**差**还在原处：`overwriteOf` 带 CFG 可达性（`happensAfter`），
`isOverwritten` 不带 —— 互斥分支里的两个赋值互相「覆盖」，但只有可达的那一次才真的丢了值。
这个差是分支互斥的保护，本轮没有动它。

## 五、误报面：语料里这个形状有多少

修好一条规则之前先量它的误报面。扫描器要切两把刀：

* **「分配之后」** —— Juliet 的指针先 `data = NULL` 再分配，那句 `NULL` 不是丢失；
* **「同一个函数」** —— 命名空间里每个变体都有自己的 `bad()`/`goodG2B()`，还用同名变量。

不切这两把刀，CWE-401 会报出 182 个「有形状的文件」；切了之后：

| 家族 | 有形状的文件 |
| --- | --- |
| CWE-401（泄漏） | **7**（全是 `_12` 变体：`data = new char` 后 `data = &dataGoodBuffer`，在**互斥的臂**里） |
| CWE-404（资源） | 0 |
| CWE-773（句柄） | 0 |
| CWE-762（分配/释放不匹配） | **14**（`_12` 变体：两条臂各 `malloc` 一次） |

⇒ 这个形状在语料里很少 ⇒ 修它的代价小，收益（新增真阳性 + 去掉误报）集中。

## 六、测量

### 六·一、两侧构建

* 旧侧 = HEAD 的引擎 + HEAD 的前端 + 本轮的测试树；新侧 = 本轮的引擎 + HEAD 的前端 + 同一棵测试树。
* 本轮**前端没变**（IR 没动）⇒ 两侧的前端类相同，只有引擎类不同。
* class 摘要（sha256 前 12 位）：

| class | 旧侧 | 新侧 | |
| --- | --- | --- | --- |
| `analyze/pointer/LostAllocations` | `2e1144dfe04c` | `b64dbe0e8c95` | **不同** |
| `minicases/R391MatrixCases` | `d38e4b05a2d6` | `d38e4b05a2d6` | 相同 |
| `minicases/MiniCases` | `992a66dac937` | `992a66dac937` | 相同 |
| `checkers/MatrixRegressionTest` | `f2dfbc240c97` | `f2dfbc240c97` | 相同 |
| `checkers/juliet/JulietSupport` | `2ae8b776bbe6` | `2ae8b776bbe6` | 相同 |

### 六·二、能力矩阵（4 格 × 两态 = 8 例）

四个格子，每格两态（报告半边 / 安静半边）：

| 格 | 形状 | 报告 | 安静 |
| --- | --- | --- | --- |
| `c401-r391-cast-temp` | 直线形状：值被另一个指针覆盖，释放的是另一个指针 | 1 | 0 |
| `c401-r391-overwritten-by-null` | 值被 null 覆盖，释放的是 null | 1 | 0 |
| `c401-r391-overwritten-in-live-arm` | 语料形状：覆盖发生在**总是执行**的臂里 | 1 | 0 |
| `c401-r391-two-allocations` | **对照组**：两次分配 ⇒ 两个 cast ⇒ 旧规则本来就报得出来 | 1 | 0 |

**矩阵 A/B（722 个半格）：SAME 719 / CHANGED 3**。
位移的 3 个半格全是本轮新增的**报告**半边（旧 0 → 新 1）⇒ **既有格子一个没动**。
对照组那格两侧都是 1 ⇒ 它本来就能报，本轮没变（它是「别把能报的形状弄坏」的钉子）。

### 六·三、模块套件（两侧同一棵测试树）

| 侧 | 找到 | 跳过 | 成功 | **红** |
| --- | --- | --- | --- | --- |
| 旧 | 2751 | 3 | 2741 | **4** |
| 新 | 2751 | 3 | 2745 | **0** |

旧侧的 4 条红正是钉新能力的那几条：`theSeventySeventhEditionCellsAreGreen`（矩阵断言）
+ 3 个新报告半边 ⇒ **旧侧在新能力上是红的，新侧是绿的**。

### 六·四、语料（家族普查，额外证据）

四个注册表各跑一遍（同一个真实 runner，同一个测试树）：

| 扫描（注册表） | 家族 | 桶数 | 动了 | 旧 TP0/FP>0/FN>0 | 新 TP0/FP>0/FN>0 |
| --- | --- | --- | --- | --- | --- |
| CWE-401（leak） | 1 | 1658 | **0** | 68 / 310 / 68 | 68 / 310 / 68 |
| CWE-404（leak） | 1 | 384 | **0** | 28 / 60 / 28 | 28 / 60 / 28 |
| CWE-476（null，对照组） | 1 | 348 | **0** | 63 / 25 / 63 | 63 / 25 / 63 |
| 流 17（all） | 110 | 1603 | **0** | 10 / 403 / 10 | 10 / 403 / 10 |

**桶的数字一个都没动。** 原因有二：桶的 TP/FP 是**布尔值**（一条误报被修掉时桶数字可能不动），
而且**带这个形状的文件所在的家族（CWE-762）跑的是 `freeNonHeapOnly` 注册表 —— 它不装泄漏检查器**
⇒ 那 3 条误报对家族数字本来就不可见。

### 六·五、发现级（20 文件抽样，按形状 × 变体铺开）

抽样覆盖：CWE-401 的 `calloc`/`malloc`/`realloc`/`new`/`strdup` 五个形状（变体 01/12/45）、
CWE-404 的两个文件形状、CWE-773 的 `fopen`/类形状/句柄形状、CWE-762 的三个「malloc 带 cast」形状、
CWE-476 的三个对照形状。

**发现级 A/B：old=245 / new=242 ⇒ 消失 3 条、新增 0 条**；
（规则, 函数）对 76 个，SAME 75 / CHANGED 1：

| 规则 | 函数 | 旧 | 新 |
| --- | --- | --- | --- |
| `MemoryLeak` | `goodG2B` | 3 | **0** |

三条消失的发现全部落在**好侧** `goodG2B` 上，且都是那句
「`Local allocation cast in goodG2B is overwritten before it is released`」——
**它们本来就是误报**（见第二节：块在两条臂上都被 `free` 释放了）。

读取器层面前后对照（`LostProbe`，同一份源码）：

| 形状 | 旧侧 | 新侧 |
| --- | --- | --- |
| `data = (char*)malloc(10); data = getPointer(); free(data);` | `LOST 0` | `LOST 1`（`overwrite=data_1 = call_1`，`name=data` ⇒ **点名的是地方**） |
| CWE-762 `new_free_char_12.cpp` 的 `goodG2B` | `LOST 1`（`name=cast` ⇒ 点名的是临时量） | `LOST 0` |

### 六·六、闸门

`suite: tests=1272 failures=0 errors=0 skipped=0`；
cases 1230 → **1238**，as-expected 1197 → **1205**，known-gaps 26、known-false-positives 7 不变
⇒ **GATE PASSED**。

## 七、遗留

1. **值层规则仍然只在「名字被释放过」的时候说话。** 检查器只在「同名、同家族、每条路径都释放」
   的分支里去问值层规则（`MemoryLeakChecker.reportLostAllocations`），
   所以「名字从来没有被释放过」的形状由名字层规则负责，两条规则不重叠。
2. **值层规则的「逃逸」判据仍然只看调用实参。**
   一个值被存进一个结构体成员或一个数组元素时，它没有「逃逸」也没有「被释放」，
   旧规则会把它当成没丢 —— 这是另一个机制（容器里的地方），本轮没有碰。
3. **分支互斥的判据仍然是「可达」而不是「常量」。**
   `if (1)` 那种常量条件在 IR 里会被折叠，但一般的 `if (c)` 只能靠可达性说话。
4. **CWE-762 家族跑的是 `freeNonHeapOnly` 注册表** ⇒ 泄漏检查器在那个家族里根本不存在，
   本轮去掉的那 3 条误报对家族数字不可见。要让家族数字反映泄漏检查器的行为，
   得让该家族跑带泄漏检查器的注册表 —— 那是 runner 的一轮改动，要单独测。

## 八、文件

* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/LostAllocations.java`（改）——
  新增 `Carriers` 记录（`all` / `places`），`carriersOf` 返回它，
  `overwriteOf` 与 `allOverwritten` 改问地方。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R391MatrixCases.java`（新）—— 4 格 × 两态。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java`（改）—— 两处接线。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`（改）——
  import、`matrixCases()` 接线、`MATRIX_CELLS` 349 → 353、
  新方法 `theSeventySeventhEditionCellsAreGreen`。
* `fathom-dfa/scripts/r270_mini_case_baseline.txt`（改）—— 闸门基线。
* `AGENTS.md`（改）—— 本轮的教训。
