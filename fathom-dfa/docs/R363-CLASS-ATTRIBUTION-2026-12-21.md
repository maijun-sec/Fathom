# R363：归属层——**类名不带家族前缀时，类成员上的发现也要算进这个桶**

## 缺口

R362 让引擎在 CWE-762 **流 01** 的 12 个桶上报出了缺陷（每桶 1 条，落在析构函数上）。
但那 12 个桶在 runner 的口径下**仍然是漏报**：发现找到了，**没人算它**。

```cpp
namespace CWE762_..._calloc_delete_01 {
class BadClass {
    char *name;
public:
    BadClass(char *name) { this->name = (char *)calloc(strlen(name) + 1, sizeof(char)); }
    ~BadClass() { delete name; }        // 引擎在这里报了发现
};
void bad() { BadClass badClassObject("BadClass"); }
}
```

## 根因：**类名里没有家族前缀**

归属是**按函数名**做的：桶的名字来自家族词干
（`CWE762_Mismatched_Memory_Management_Routines__calloc_delete_01_bad`），
发现落在哪个名字上就算这个桶的。

而 CWE-762 的类叫 **`BadClass`** —— **不带任何家族前缀**：

| 家族 | 类名 | 析构函数的 qualified name | 命中坏侧？ |
| --- | --- | --- | --- |
| CWE-590（流 81/82） | `CWE590_..._81_bad` | `CWE590_..._81_bad::~CWE590_..._81_bad` | ✔（R298 的 qualified 匹配） |
| **CWE-762（流 01）** | **`BadClass`** | `CWE762_..._calloc_delete_01::~BadClass` | ✘ |

R298 的修法是「按 qualified name 匹配成员」—— 那要求桶的名字里带着类名。
CWE-590 的类名**带**（`CWE590_..._81_bad`），CWE-762 的**不带** ⇒ 同一个形状，两种命运。

⇒ 归属层需要知道**这个桶的文件里定义了哪些类**，并按**文件属于哪一侧**把它们分进
坏侧或好侧。

## 改法（2 个文件，都是测试层）

### 1. `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`

1. **每个文件收集它定义的类**：TAC 里每个成员函数都带着它所属的类
   （`TacFunction.enclosingClass()`）⇒ 新增 `classNamesOf(prog)`，从文件自己的
   TAC 里读出来，**不用扫源码**。
2. **按文件分侧**：`FamilyFile` 多带一个 `classNames`；桶级汇总时，
   **在回退改写之前**分成 `familyBadClasses`（有坏侧入口的文件）与
   `familyGoodClasses`（有好侧入口的文件）。
   ⚠ 回退会把每个文件都补上家族的坏/好名字，所以**收集必须在回退之前**。
3. **并进名字集合**：`countFile` 新增一个重载，把桶的类名并进 `badNames` /
   `goodNames`（类名本身 + `~类名`，因为析构函数的名字是 `~BadClass`）。

两个纪律：

* **类名是桶级的，不是文件级的。** reporter 在桶内共享 ⇒ 坏侧的发现每个文件都看得见；
  若类名按文件放，好侧的文件会因为坏侧的发现而记成自己的漏报。
* **两侧都定义的同名类不判定。** 它说明不了自己属于哪一侧；判了就是一次双重计数。
  （与「集合里不只一种就不判定」同纪律。）

### 2. `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R363ClassAttributionTest.java`（新增）

端到端地跑**真实 runner**（`runFamily`）在一个两文件的桶上：坏侧用 `BadClass`、
好侧用 `GoodClass`。两条断言：坏侧的析构函数算真阳性、好侧的析构函数不算误报。

⚠ 这个测试**只用 HEAD 已有的 API**（`runFamily`），所以旧侧也能编译 ⇒ 旧侧必红
（这正是鉴别力）；若它调用新加的重载，旧侧会**编译失败**，两侧都跑不起来。

## 测量

### 归属单测（两侧）

| 侧 | 结果 |
| --- | --- |
| 旧侧（HEAD 的 runner） | 2 tests found / **1 failed** —— `findingOnTheBadDestructorIsAttributed`：桶的判定是 `[0, 0, 0, 2, 2]`（TP=0、FN=2） |
| 新侧 | 2 tests found / **2 successful / 0 failed** |

⇒ 旧侧在新用例上红 ⇒ 新用例有鉴别力。

### 语料：真实 runner 逐桶判定

用**真实 runner**（`runFamily`，与语料 driver 调的是同一个）跑，每桶打印
`{parseFail, tp, fp, fn, tn}`：

| 家族 | 流 | 桶 | 旧侧 | 新侧 | 变化 |
| --- | --- | --- | --- | --- | --- |
| CWE-762 | **01**（靶子） | 86 | **12 桶 TP=0、FN=2**；其余 74 桶 TP≥1 | **86 桶全部 TP≥1、FN=0、FP=0** | **+12 桶（TP 0→2、FN 2→0），FP ±0** |
| CWE-762 | 83, 84 | 148 | 全 TP | 全 TP | **零位移** |
| CWE-761 | 01, 17, 41, 54, 81, 82, 83, 84 | 96 | 24 桶 TP=0 | 同 | **零位移** |
| CWE-590 | 81, 82 | 134 | 88 桶 TP=0 | 同 | **零位移** |
| 污点 6 家族 × 20 桶 | — | 120 | — | 同 | **零位移** |

靶子流按**文件行**算：12 桶 × 2 文件 = **+24 TP 行、−24 FN 行**，**FP ±0**
（好侧一个新增误报都没有）。

### 模块套件与闸门

| 套件 | 新侧 |
| --- | --- |
| fathom-dfa | 2550 found / 3 skipped / 2544 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** |

⚠ R363 的归属测试在 `checkers.juliet` 包里，模块套件排除了该包
（`--exclude-classname=.*checkers\.juliet\..*`）⇒ 它不在 2550 里，单独跑：
新侧 2 found / 2 successful，旧侧 2 found / **1 failed**。

闸门：1094 例 0 失败；cases 1060、as-expected 1027、known-gaps 26、
known-false-positives 7 ⇒ **GATE PASSED**（未改基线）。

## 遗留

1. **CWE-761 流 41 / 82 的 24 桶在真实 runner 口径下仍是漏报**（TP=0、FN>0），
   而自由侧的自写探针说它们「全坏侧命中」⇒ **两个口径不一致**，需要按真实 runner
   的口径复查（AGENTS.md 里 R345/R346 的遗留同族）。
2. **CWE-590 流 81/82 的 88 个桶同样是真实 runner 口径下的漏报** ⇒ 与 R361 遗留的
   「指针种类 = 被指向对象种类」有关（`declare`/`static`/`placement_new` 三类来源）。
3. **CWE-114 的 w32 流 32/34 两个桶在真实 runner 口径下也是漏报**（抽样命中）。
