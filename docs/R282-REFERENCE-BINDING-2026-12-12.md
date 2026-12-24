# R282：C++ 引用绑定

## 1. 这一轮要做什么

R281 结束时，污点家族剩下的漏报是按**格子**（family × flow variant）分布的。扣掉底噪之后，
三个污点家族里**都被 100% 漏掉**的格子只有一个：**33 —— C++ 引用，同一函数**（CWE134 60 个文件、
CWE36 40 个、CWE23 40 个，合计 **140** 个文件）。

这一轮就修它：**引用绑定必须保持别名**。

## 2. 先量：断在哪一环

### 2.1 上一轮留在便签上的判断是错的

便签写的是「CWE134 有 67a/67b 且全漏」。变体表里**没有** 67a/67b —— CWE134 的变体是
33、43、62a、62b、72a、72b、73a、73b、74a、74b、81a、82a、83a、84a。67a/67b 是**别的家族**
的变体。这一轮的目标是**重新按格子实测**出来的，不是照着便签做的。

### 2.2 格子：family × flow variant

每个格子 = 一个家族的一个 flow variant。格子里的文件数取自语料目录，漏报数取自语料跑的日志。

### 2.3 底噪：路径遍历家族每格都漏 10 个

路径遍历家族（CWE36 / CWE23）**每一格**都漏 10 个文件，连跟数据流无关的格子也是 10 个。
查这 10 个是谁：**全是 `w32CreateFile` 的文件** —— 它们在 Linux 上根本不存在。格子 `01` 与
格子 `33` 的漏报**一个文件都不重合**。

⇒ 每一格真正的缺口 = 比例 − 那个底噪。**不先扣掉它，每个数字都会被读大两倍。**

### 2.4 断点实测：三种绑定的对照

合成用例（同一份源码，只换绑定写法）：**普通拷贝** / **指针** / **引用**。

| 写法 | 改前 | 改后 |
| --- | --- | --- |
| `char *r = data;`（普通拷贝） | 0 | 0 |
| `char *r = &data;`（指针） | 1 | 1 |
| `char * &r = data;`（引用） | **0** | **1** |

⇒ **别名机制本身是好的**（指针那一行改前改后都是 1），**丢的是引用的下降级**。

## 3. 根因

### 3.1 前端把引用降成了拷贝

真实文件的 TAC（改前）：

```text
dataRef_0 = data_0        // char * &dataRef = data;    ← 降成了「取当时的值」
data_1 = dataBuffer_0     // data = dataBuffer;
call_6 = recv_0(...)      // 污点落在 data_1 上
data_2 = dataRef_0        // char * data = dataRef;      （内层块）
call_12 = printf_0(data_2) // sink
```

C++ 引用是变量的**别名**，但下降级把它降成了**值的拷贝**：`dataRef_0 = data_0` 取的是绑定那一刻
`data` 的值（那时还没有值）。后来 `data_1` 上的污点因此到不了 `dataRef_0`，再拷进 `data_2` 时
就是干净的，sink 也就干净。

### 3.2 为什么分析层不用改

引用绑定可以降级成**指针形状 + 隐式解引用**：绑定持有被绑定对象的**地址**，每次读取**透过它
load**。这个形状分析层已经认识：

* R275 规则：`pp = &p` ⇒ 指针携带被指对象的污点（`pp_1 = &p` 的右值是 `AddressOf` 常量，
  不是变量，所以普通的前向赋值规则不触发；R275 专门补了这一条）；
* `Load` 规则：地址带污点 ⇒ load 的结果带污点。

探针实测（G1/G2/G3：指针 + 直接用 / 解引用 / 拷贝）三条都是 1 ⇒ **透过地址的 load 会带污点**。

⇒ 修在**前端**，分析层一行不动。

## 4. 实现

### 4.1 前端（CDT）：绑定持有地址

`InitializerTranslator.apply` 的 equals-initializer 分支里，目标类型是 `TacType.Reference`
时，发的是 `Assign(target, AddressOf(initializer))` 而不是 `Assign(target, value)`：

```java
if (clause instanceof IASTExpression e
        && target.type() instanceof TacType.Reference ref) {
    TacOperand addr = expressions.referenceTarget(
            e, new TacType.Pointer(ref.referent()));
    if (addr != null) {
        ctx.emit(new TacInstruction.Assign(target, addr));
        ctx.recordReferenceBinding(varName);
        ctx.emitComment("reference binding: " + varName + " -> " + addr);
        return;
    }
}
```

### 4.2 前端（CDT）：读要透过地址 load

`ExpressionTranslator.translateId`：名字是**绑定**时，读的是 `Load(binding, referent)`。

### 4.3 前端（CDT）：写要透过地址 store

`ExpressionTranslator.translateAssign`：名字是**绑定**时，写的是 `Store(binding, value)`，而且
**不给绑定升版本** —— 绑定必须一直是那个地址，后面的读才能继续透过它 load。

### 4.4 引用形参不是绑定

引用**形参**（`void f(char * &p)`）手里已经是调用方的值，读它就是读它自己的值，不该有 load。
**类型分不出来**：`std::vector<char*>` 在 TAC 里退化成 `Primitive(INT)`，看不到「值」还是「对象」。

⇒ 只能靠**作用域**分：`TacBuilderContext.referenceBindings` 记下本函数里哪些名字是绑定，
每次 `enterFunction` 清空。

### 4.5 绑定到临时量不是绑定

`const Base &obj = Safe();` —— 绑定的是**临时量**。临时量不是对象：它只活到整个表达式结束，
它的地址也不指向任何具名对象。

⇒ 这种情况**保持拷贝下降**。这不只是语义上的讲究：R263 的成员分派要从**构造调用**的名字上
读出类名（`Safe()` ⇒ `Safe`），降成地址之后类名就没了，于是
`R262MemberDispatchTest` 的两条用例当场变红（一条类名读不出来，一条把不该报的报了）。

判据落在 AST 上：CDT 端是 `rootIdentifier(lvalue)` 为空（不是具名左值），clang 端是初始化
节点不是 `Ref`（也不是以 `Ref` 为基的 `Member` / `Index`）。

### 4.6 前端（clang）：同样的三处

clang 前端是另一条下降路径，同一个修法落在三处：`ClangTranslator` 的声明路径（绑定持有地址）、
`reference()`（读透过地址 load）、`assignment()`（写透过地址 store）。

### 4.7 IR_VERSION

IR 形状变了（`Assign` 的右值可以是 `AddressOf`，绑定多了一条读路径），`TacProgram.IR_VERSION`
从 `r281` 升到 **`r282`** —— 缓存键带版本号，不升就会拿旧缓存当新结果。

## 5. 用例

`R282ReferenceMiniCases`（**16 条**，全部先探针实测再写断言）：

| 组 | 形状 | 期望 |
| --- | --- | --- |
| A | 引用在 sink 处读 | 1 |
| A | 引用 + 遮蔽拷贝（Juliet 33 的形状） | 1 |
| A | Juliet 33 的原味（数组 + `recv`） | 1 |
| A | 绑定时对象已经带污点 | 1 |
| A | 同一个引用读两次 | 2 |
| A | `printf` 家族 | 1 |
| B | 干净引用 | 0 |
| B | 干净引用 + `printf` | 0 |
| B | 普通拷贝（快照语义不变） | 0 |
| C | 引用**形参**（不是绑定） | 1 |
| C | 穿过引用**形参**的写 | 1 |
| C | 绑定到带污点的临时量（保持拷贝） | 1 |
| C | 绑定到干净的临时量 | 0 |
| D | **已知缺口**：穿过绑定的写不到对象 | 0 |
| D | **已知缺口**：穿过绑定的写不到成员 | 0 |
| D | **已知缺口**：文件作用域的引用绑定 | 0 |

闸门基线 **379 → 395**（358 as-expected / 30 known-gaps / 7 known-false-positives）。

## 6. A/B 测量

### 6.1 全模块 A/B

两侧共用同一套 runner 类、同一份命令行，只有被测引擎不同（old = 上一轮的提交 `760be87`，
new = 工作树），逐类比较而不是比总数：

```
old   rc=0 classes=282 sum=1757 maven=[1757, 0, 0, 6]
new   rc=0 classes=282 sum=1773 maven=[1773, 0, 0, 6]
  io.github.maijunsec.fathom.dfa.minicases.MiniCaseSuiteTest   old=[381, 0, 0, 0] new=[397, 0, 0, 0]

classes compared: 282, classes that moved: 1
```

两侧的**类集合相同**（282 个类），只有 mini-case 套件动了（381 → 397，即本轮新增的 16 条
用例），0 失败 0 错误。

**这一轮的 A/B 抓到过一个真回归**：首版实现给引用**读**加 load 时，引用**形参**也被加了，
于是 `R262MemberDispatchTest` 的两条用例当场变红 —— 构造临时量的类名读不出来（`[Safe]` 变成
`[]`），以及一条**误报**（不该报的报了）。根因见 §4.5：绑定到临时量不是绑定。修好之后复测，
两条用例回到绿色，上面这张表就是修好之后的。


### 6.2 语料 A/B

18 个驱动、66464 个文件，两侧同一套 runner 类、同一份命令行：

```
old   rc=0 drivers=18 files=66464 TP=35799 FP=8250 FN=30665 TN=58214
new   rc=0 drivers=18 files=66464 TP=35959 FP=8250 FN=30505 TN=58214
```

只有 4 个驱动动了：

| driver | old TP/FP/FN/TN | new TP/FP/FN/TN |
| --- | --- | --- |
| Cwe134 | 4264 / 0 / 656 / 4920 | 4324 / 0 / 596 / 4920 |
| Cwe23 | 2980 / 0 / 920 / 3900 | 3020 / 0 / 880 / 3900 |
| Cwe36 | 2980 / 0 / 920 / 3900 | 3020 / 0 / 880 / 3900 |
| Cwe78 | 6670 / 0 / 1130 / 7800 | 6690 / 0 / 1110 / 7800 |

**误报 +0，真阴性 +0** ⇒ 这一轮只加召回，没有换来的误报。

**交叉校验**：旧侧（上一轮的提交）逐位复现了 R281 的最终数字（TP 35799 / FP 8250 /
FN 30665 / TN 58214）—— 两侧读的是同一批文件，差别只可能来自引擎。

### 6.3 格子复核

按 flow variant 把漏报分组（文件名的尾部带着变体号）：

```
false negatives: old=30665 new=30505 fixed=160 appeared=0

driver                   variant    fixed
JulietTestRunnerCwe134       33         60
JulietTestRunnerCwe23        33         40
JulietTestRunnerCwe36        33         40
JulietTestRunnerCwe78        33         20
```

**修好的 160 条全部落在格子 33**，**新出现的漏报 0 条**。

格子 33 本身（文件数取自语料目录，漏报数取自语料日志）：

| 家族 | 文件数 | 改前漏 | 改后漏 | 剩下的漏是什么 |
| --- | --- | --- | --- | --- |
| CWE134 | 60 | 60（100%） | **0（0%）** | — |
| CWE36 | 50 | 50（100%） | 10（20%） | `w32CreateFile` 的文件（Linux 上不存在） |
| CWE23 | 50 | 50（100%） | 10（20%） | 同上 |
| CWE78 | 100 | 30（30%） | 10（10%） | `wchar_t` + `w32_execv` / `w32_execvp`（Windows 分支） |

⇒ **扣掉底噪之后，格子 33 在四个家族里都是 0 漏。**


### 6.4 `fathom-clang`

`mvn -o -pl fathom-clang -am test` ⇒ **134 项全绿**，BUILD SUCCESS。

## 7. 边界

* **只做值型 referent 的本地绑定。** 引用指向**对象类型**（struct / class）时，读成员是通的，
  但**写穿引用到成员**还到不了成员（已知缺口）。
* **文件作用域的引用绑定**没有做：绑定表是按函数记的，文件作用域的绑定活得更久；而且全局变量
  的 SSA 名与函数内的版本会撞名（R269 记过这个坑）。已知缺口。
* **引用形参**保持原样：它手里已经是调用方的值。
* **绑定到临时量**保持拷贝下降（见 §4.5）。
* **clang 前端**的修法没有进语料测量 —— 语料跑的是 CDT 前端那一侧；clang 侧由它自己的测试
  套件量。

## 8. 数字

| 项目 | 改前 | 改后 | 差 |
| --- | --- | --- | --- |
| mini-case 用例 | 379 | 395 | +16 |
| 全模块测试数（282 个类） | 1757 | 1773 | +16 |
| 语料 TP | 35799 | 35959 | **+160** |
| 语料 FP | 8250 | 8250 | **+0** |
| 语料 FN | 30665 | 30505 | **-160** |
| 语料 TN | 58214 | 58214 | **+0** |

## 9. 下一轮

这一轮把格子 33 关掉了。剩下的格子按**扣掉底噪之后**的漏报数排：

| 格子 | 形状 | CWE36 | CWE23 | CWE78 | 合计 |
| --- | --- | --- | --- | --- | --- |
| 68a / 68b | **文件作用域的全局，跨翻译单元** | 40 + 40 | 40 + 40 | — | **160** |
| 34 | union 的两种访问方式 | 40 | 40 | — | 80 |
| 21 / 42 / 43 / 22a / 22b / 61a / 61b / 62a / 62b / 83a / 84a | 各类跨函数 | 每格 20 | 每格 20 | 每格 40 | — |

⇒ **下一轮的目标：格子 68a / 68b**（160 个文件，是剩下最大的一个）。

它的形状（`CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68a.cpp`）：

```c
char * CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68_badData;  // 文件作用域的全局
...
void bad() {
    char * data; ... data = dataBuffer; ...
    CWE36_..._68_badData = data;   // 污点写进全局
    badSink();                     // 另一个翻译单元里的 sink 读这个全局
}
```

⇒ 断点大概在**全局变量的污点要能跨翻译单元**：TAC 里全局是 `TacProgram` 的 global 表，
写进去的是一次 `Assign`，读它的是另一个 TU 的 `Load` / 直接读 —— 分析层现在没有把
「全局变量的污点」和「读它的那个 TU」连起来。

下一步先探针实测这个形状（写全局 → 跨文件读 → sink），确认断点到底在全局表的污点记录上
还是在跨 TU 的边上，再动手。

