# R364：归属层——**裸名 helper（`badSink`）上的发现要够得着桶的 canonical 名**

## 缺口

R363 之后，**真实 runner 口径**下 CWE-761 **流 41** 的 12 个桶仍然是漏报
（TP=0、FN>0），而自由侧的自写探针却说它们「全坏侧命中」
⇒ **两个口径不一致**，根因在归属层。

探针实测（`tmp/r364/gap_R364AttributionGap.txt`）：

```
BUCKET CWE761_Free_Pointer_Not_at_Start_of_Buffer__char_connect_socket_41
  shortNamesInSource=[badSink, goodB2GSink, goodB2G]
  FINDING plain=badSink qualified=badSink inBad=false inGood=false
```

引擎**报了**（就报在 `badSink` 上），但桶的名字集合里没有 `badSink`
⇒ **没人算它** ⇒ 记成 FN。

## 根因：**桶的 canonical 名带前缀，helper 的名字是裸的**

归属是**按函数名**做的，而 Juliet 的流 41 文件长这样：

```c
static void badSink(char * data)          /* 裸名 helper：缺陷在这里 */
{
    for (; *data != '\0'; data++) { ... }
    free(data);
}

void CWE761_..._char_connect_socket_41_bad()   /* 带前缀的 canonical 坏侧 */
{
    char * data = (char *)malloc(100);
    data[0] = '\0';
    badSink(data);
}
```

桶的 canonical 坏侧是 `CWE761_..._41_bad`，`expandFamilyNames` 把它展开成
`..._41_bad` / `..._41_badSink` / `..._41_badSource` / … **一整套带前缀的形态**，
再加上 R30 那条「裸尾名」分支给出的 **`bad`** 一个。

⇒ **`badSink` 这一个形态没人给。**

R283 的「裸入口点 ⇒ helper 形态」分支本来是给这件事准备的，但它的判据是
**输入本身**是不是裸入口点（`ENTRY_POINT_NAME`）——这里输入是带前缀的
`..._41_bad`，分支不触发。

## 改法（1 个文件，测试层）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`

`expandFamilyNames` 的 R30 裸尾名分支里，**尾 kind 本身是入口点**时
（`bad` / `good` / `goodG2B` / `goodB2G` 及编号变体），把它展开成它的
**helper 形态**：

| canonical | 派生出的裸形态 |
| --- | --- |
| `..._41_bad` | `bad`、`badSink`、`badVaSink`、`badListSink`、`badSource`、`badHelper`、`badFunction`、`badGlobal`，以及 R292 的分片形态 `badSink_b` … `badSink_e` |
| `..._41_good` | `good`、`goodSink`、… |
| `..._41_goodG2B` | `goodG2B`、`goodG2BSink`、… |

### 为什么是「派生」而不是「从源文件里捞」

R453 试过把源文件里声明的裸名灌进名字集合（`shortNames.addAll(shortFns)`），
结果 **CWE-78/190/191 的精度掉了 2–4pp**：那些 C 文件把**好侧入口点**写成裸名
（`goodG2B`），灌进去之后引擎在好侧的那些**误报**第一次被算成误报，指标随之变差。

本轮的派生是**从 canonical 的 kind 推出来的**，不读源文件：

* kind 决定**归属哪一侧**：`..._bad` 认领 `badSink`，`..._goodG2B` 认领 `goodG2BSink`；
* 源文件里声明了什么与归属无关 ⇒ 不会再出现「两半测试用例各有一个 canonical 判定」。

### 安全性（先查后改）

在 11 个相关家族（590/761/762/78/134/36/23/114/90/190/191）扫描了
**33573 个带裸名的文件**：

* 裸名清单里 **0 处侧别矛盾** —— 没有任何好侧文件声明 `bad*` 裸名，
  也没有任何坏侧文件声明 `good*` 裸名 ⇒ 派生出来的形态不会串侧；
* 坏侧的裸 helper 在语料里**真实存在**（`badSink` 8289 个文件、
  `badSource` 1470、`badSink_b` … `badSink_e` 1338/1338/892/446、
  `badVaSink` 870）⇒ 派生有实际效果；
* 好侧的裸 helper 语料里写成 **`goodG2BSink` / `goodB2GSink`**（变体），
  **不是** `goodSink` ⇒ 本轮派生对好侧在语料上是**惰性的**
  （见「遗留」第 1 条）。

## 新增测试

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R364BareHelperAttributionTest.java`

端到端地跑**真实 runner**（`runFamily`）在一个单文件桶上：坏侧与好侧各带一个
**裸名 sink helper**（`badSink` / `goodSink`），canonical 坏/好带前缀。

* 报告格：缺陷在**坏侧**的裸 helper 上 ⇒ 必须记成**真阳性**；
* 孪生格：同一份代码，缺陷在**好侧**的裸 helper 上 ⇒ 必须记成**误报**，
  坏侧不得记成真阳性。

⚠ 这个测试**只用 HEAD 已有的 API**（`runFamily`），所以旧侧也能编译 ⇒ 旧侧必红
（这正是鉴别力）；若它调用本轮新加的 API，旧侧会**编译失败**，两侧都跑不起来。

## 测量

### 归属单测（两侧）

| 侧 | 结果 |
| --- | --- |
| 旧侧（HEAD 的 runner） | 2 tests found / **0 successful / 2 failed** —— 桶的判定是 `[0, 0, 0, 1, 1]`（TP=0、FP=0、FN=1） |
| 新侧 | 2 tests found / **2 successful / 0 failed** |

⇒ 旧侧在新用例上红 ⇒ 新用例有鉴别力。

### 语料：真实 runner 逐桶判定（两侧，桶集一致）

用**真实 runner**（`runFamily`，与语料 driver 调的是同一个）跑，每桶打印
`{parseFail, tp, fp, fn, tn}`。

| 家族 | 取样 | 桶 | SAME | CHANGED | TP Δ | FP Δ | FN Δ | TN Δ |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **CWE-761** | 流 01,17,41,54,81,82,83,84（靶子） | 96 | 84 | **12** | **+12** | **0** | **−12** | 0 |
| CWE-762 | 流 01,82,83,84 | 308 | 308 | 0 | 0 | 0 | 0 | 0 |
| **CWE-590** | 全家族 | 2680 | 2644 | **36** | **+36** | **0** | **−36** | 0 |
| CWE-78 | stride 13 | 370 | 362 | **8** | **+8** | **0** | **−8** | 0 |
| CWE-190 | stride 13 | 305 | 275 | **30** | **+30** | **0** | **−30** | 0 |
| CWE-191 | stride 13 | 228 | 209 | **19** | **+19** | **0** | **−19** | 0 |
| CWE-134 | stride 13 | 222 | 220 | **2** | **+2** | **0** | **−2** | 0 |
| CWE-36 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-23 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-114 | stride 13 | 45 | 44 | **1** | **+1** | **0** | **−1** | 0 |
| CWE-90 | stride 13 | 37 | 36 | **1** | **+1** | **0** | **−1** | 0 |
| **合计** | — | **4661** | **4552** | **109** | **+109** | **0** | **−109** | **0** |

**109 个变化的桶全部是增益**：真阳性 +1、漏报 −1、**误报 ±0**、真阴性 ±0。
**没有一个桶回退。**

CWE-78 / CWE-190 / CWE-191 正是 **R453 当年回退的那三个家族**：
本轮的派生**没有**重演那次回退（精度没掉）—— 因为它不从源文件里捞裸名。

### 模块套件与闸门

| 套件 | 旧侧 | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2550 found / 3 skipped / 2544 successful / **0 failed** | 2550 found / 3 skipped / 2544 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** | 105 found / 0 skipped / 105 successful / **0 failed** |

⚠ R364 的归属测试在 `checkers.juliet` 包里，模块套件排除了该包
（`--exclude-classname=.*checkers\.juliet\..*`）⇒ 它不在套件里，单独跑：
新侧 2 found / 2 successful，旧侧 2 found / **2 failed**。

闸门：1094 例 0 失败；cases 1060、as-expected 1027、
known-gaps 26、known-false-positives 7 ⇒ **GATE PASSED**（未改基线，
与 R363 逐位相同）。

## 遗留

1. **好侧的裸 helper 仍然够不着**：canonical 的 `_good` 说不清清它是 G2B 还是 B2G，
   而语料里好侧写的是 `goodG2BSink` / `goodB2GSink` ⇒ 引擎在好侧裸 helper 上的
   **误报仍然不被计数**。R453 试过把源文件里的裸名灌进去（那样就能覆盖），
   CWE-78/190/191 的精度掉了 2–4pp ⇒ **不要重做**；真要覆盖，得先弄清
   「canonical 的 `_good` 对应哪个变体」。
2. **CWE-761 流 82 的 12 个桶仍然是漏报**：那是**类成员**形状
   （`CWE761_..._82_bad::action`），类名带家族前缀，但**行外定义的成员函数**
   在 IR 里没有 `enclosingClass()` ⇒ 归属层拿不到类名 ⇒ 下一个靶子。
3. **CWE-590 流 81/82 的 88 个桶仍然是漏报**（R361/R362 遗留同族：
   指针种类 = 被指向对象种类）。
4. **CWE-114 的 w32 流 32/34 两个桶仍然是漏报**（R363 遗留同族）。
5. 本轮**没有跑全量语料**：CWE-78/190/191 与 134/36/23/114/90 是
   **stride 13 的系统抽样**（按字典序铺开，不是取前 N），CWE-590/762/761 是
   全家族或整流取样。
