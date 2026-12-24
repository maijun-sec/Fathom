# R381：构造释放成员，析构又释放一次 ⇒ 同一块被释放两次

> 本轮的结论：**「这是同一个类字段」这个问题，前端已经回答过了**。
> ⇒ 成员的身份用前端的**类字段键**（`classFieldKey`），
> 不要用「类的字段表」自己重建一遍。
> ★第一版用「类的字段表」，自写用例全绿、**语料零位移**——
> 因为语料的类声明在**解析器没读到的头文件**里。

## 一、缺口：流 83 / 84 整族沉默

语料自己给这一族起了名字：**流 83**「data passed to class constructor and destructor by
declaring the class object on the stack」与**流 84**（同一个形状，对象在**堆**上）：

```c
/* 流 83 / 84：类的声明在头文件里，构造/析构在 .cpp 里 */
class CWE415_..._83_bad
{
public:
    CWE415_..._83_bad(char * dataCopy);
    ~CWE415_..._83_bad();
private:
    char * data;
};

CWE415_..._83_bad::CWE415_..._83_bad(char * dataCopy)
{
    data = dataCopy;
    data = new char;
    free(data);                 /* ★构造里就释放了 */
}

CWE415_..._83_bad::~CWE415_..._83_bad()
{
    free(data);                 /* ★析构里又释放一次 */
}

/* 流 83：栈上 */
void bad()
{
    char * data = NULL;
    CWE415_..._83_bad badObject(data);
}                               /* 析构 → 再释放一次 */

/* 流 84：堆上 */
void bad()
{
    char * data = NULL;
    CWE415_..._83_bad * badObject = new CWE415_..._83_bad(data);
    delete badObject;                   /* 析构 → 再释放一次 */
}
```

好侧两个孪生各只释放一次（goodG2B：构造**不**释放；goodB2G：析构**不**释放）⇒ 不该报。

## 二、机制：两次释放不在同一条调用链上

R375–R380 做的都是**同一条链**上的事：把「被调方释放的东西」与「调用方自己释放的东西」对上。
那条链的前提是**两次释放在同一个函数里**——调用方释放一次，被调方释放一次。

构造 / 析构这一族**不满足这个前提**：两次释放在**两个不同的方法**里。
⇒ 「调用方 vs 被调方」的框架**用不上**，要换成**方法 vs 方法**的对照。

### ★第一版：拿「类的字段表」当成员的身份 ⇒ 语料零位移

第一版的判据是「类的类型里的字段名 + 字段类型」。在**类声明和代码同一个文件**时它成立
（自写用例全绿）。但语料的形状是：

* 类的声明在**头文件**里（`CWE415_..._83.h`）；
* 解析器**没读到那个头文件**（runner 没把 include 路径交给 CDT）。

⇒ 类的类型是 `struct CWE415_..._83_bad{}`——**字段是空的**；
⇒ 析构里成员变量的类型是 `int`（前端不知道成员的类型）；
⇒ 判据永远不成立 ⇒ **40 个桶一个不动**。

> ★★ **教训：自写用例全绿 ≠ 规则在真实形状上生效。**
> 先用探针**看真实语料的 TAC**（`tmp/r381/probe/Corpus83.java`），
> 再写规则。第一版的 TAC 里，`struct ... {}` 的**空括号**就是答案。

### ★成员的身份：前端已经回答过了

前端（R450）有一张**类字段键**表：构造里第一次「像字段的赋值」给成员一个键
（`Class.field`），析构里**同名**的变量被打上**同一个键**
（`TacFunction.classFieldKey`）。

实测的 TAC（语料真实文件）：

```
function CWE415_..._83_bad enclosing=CWE415_..._83_bad
    classFieldKeys={data_0=...83_bad.data, data_1=...83_bad.data}
    Assign : data_1 = alloc_0
    Free   : delete data_1

function ~CWE415_..._83_bad enclosing=CWE415_..._83_bad
    classFieldKeys={data_0=...83_bad.data}
    Free   : delete data_0
```

⇒ 两边释放的变量**键相同** ⇒ **同一个成员** ⇒ 同一块被还了两次。
⇒ 而且这条判据**不需要类的字段表**：类的声明读不到时照样成立。

## 三、修法：用类字段键对账

```java
// DoubleFreeChecker: R381
Map<String, MemberRelease> ctor = memberReleases(methods, className);
Map<String, MemberRelease> dtor = memberReleases(methods, "~" + className);
for (Map.Entry<String, MemberRelease> e : ctor.entrySet()) {
    if (!dtor.containsKey(e.getKey())) continue;
    ...
}
```

* **键相同** ⇒ 同一个成员（键就是前端的答案）。
* **「是堆块」**由**构造那次释放的值来自分配**决定——不是由成员的类型决定
  （解析器读不到类时，成员的类型是 `int`）。
* **成员在释放之后又被写**（构造里）或**被本类别的方法写** ⇒ 那时它装的是另一块
  ⇒ 不报。
* **落点**：栈形状落在**构造调用**上（前端不留析构的调用点），
  堆形状落在**析构调用**上。

## 四、用例：5 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R381MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r381-constructor-destructor-quiet` | 0 | 0 |
| `c415-r381-constructor-destructor-report` | 0 | 1 |
| `c415-r381-declared-elsewhere-quiet` | 0 | 0 |
| `c415-r381-declared-elsewhere-report` | 0 | 1 |
| `c415-r381-delete-member-quiet` | 0 | 0 |
| `c415-r381-delete-member-report` | 0 | 1 |
| `c415-r381-heap-object-quiet` | 0 | 0 |
| `c415-r381-heap-object-report` | 0 | 1 |
| `c415-r381-other-member-quiet` | 0 | 0 |
| `c415-r381-other-member-report` | 0 | 1 |

* **旧侧恰好红在 5 个报告半边上**，新侧 10 个半边全绿 ⇒ 用例精确钉住了新能力。
* 第一格是**语料形状**（栈对象），安静半边是它的孪生：**构造不释放**那个成员
  ⇒ 那块只被释放一次。
* 第二格是**流 84**（堆对象，`new` + `delete`）⇒ 前端留着析构调用，落点因此不同。
* 第三格钉**释放的另一种形态**（`delete[]`）。
* 第四格钉**成员不是唯一的那个**：类有两个成员，构造与析构释放**同一个**；
  安静孪生让析构释放**另一个** ⇒ 两次释放还给的是两块。
* 第五格钉**类声明在另一个文件**：解析器读不到那个声明 ⇒ 成员的类型是 `int`、
  类的字段表是空的 ⇒ 成员的身份只能来自类字段键。**这一格钉的正是第一版失配的地方。**

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2670 | 3 | 2664 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2670 | 3 | 2658 | 6 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上：**6 个失败 = 5 个报告格 + 1 个读它们的矩阵回归方法**，
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`23f55f4`）的**引擎**（本轮只改了检查器，前端没动 ⇒ 旧侧的前端
就是 HEAD 的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-415**（double free 注册表）——本轮的靶子，**全桶**；
* **CWE-590 / CWE-762 / CWE-761**（free 注册表）——**共用释放摘要**
  ⇒ 原则上会动，跑出来是**零位移**才算干净；
* **CWE-401**（leak 注册表）——对照组。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP +160  FP 0  FN −160  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-761                     192 buckets  SAME   192 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1835 buckets  SAME  1795 CHANGED   40   TP +160  FP 0  FN −160  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 68      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 83      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 84      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 922 | 40 | +160 | 0 | −160 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-761 | stride 3 | 192 | 192 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1835** | **1795** | **40** | +160 | 0 | −160 | 0 |

**CWE-415 按流号**（本轮的机制级数字）：

| 流号 | 桶数 | SAME | CHANGED | 旧侧静默 | 新侧静默 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 01 | 22 | 22 | 0 | 0 | 0 | 0 | 0 |
| 02 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 03 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 04 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 05 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 06 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 07 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 08 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 09 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 10 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 11 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 12 | 20 | 20 | 0 | 20 | 20 | 14 | 14 |
| 13 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 14 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 15 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 16 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 17 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 18 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 21 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 22 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 31 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 32 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 33 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 34 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 41 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 42 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 43 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 44 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 45 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 63 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 64 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 65 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 66 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 67 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 68 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 72 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 73 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 74 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 81 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 82 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 84 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，R374 新增，double free 注册表）
重放流 83 / 84 的桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 40 | 40 |
| **静默**的桶 | **40** | **0** |
| 有坏侧 finding 的桶 | 0 | 0 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 0 | 0 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=40}` | `{0=40}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 0 / 0 | 40 / 0 |
| NEW rule（qualified 名） | 0 / 0 | 0 / 0 |

⇒ 引擎层：**落在好侧函数上的 finding 必须一条不多**。

★新侧那 40 条 finding 落在**普通名** `bad` 上（qualified 名是
`CWE415_..._83::bad`——命名空间是**不带 `_bad` 后缀**的族名），
所以 **qualified 读法数不到它们**（落 `OTHER`），**普通名读法数到**。
runner 自己的归属用的正是**普通名**（`countFile` 读 finding 携带的函数名），
所以那 40 桶在 runner 层是真阳性（ΔTP +160 = 40 桶 × 4 个文件拼写）。

## 八、闸门

```
suite: tests=1200 failures=0 errors=0 skipped=0
  cases                    1166
  as-expected              1133
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **「成员被本类别的方法写」只按名字判断**：类**外面**的代码写这个公开成员时
   （`obj.data = other;`）仍会报 ⇒ 那一类只会少报的方向走。
2. **析构在栈形状里没有调用点**：落点因此落在**构造调用**上（读者看到的是「构造」，
   而释放的另一半在析构里）。
3. **类的方法表按叶子名建**：同名类跨命名空间会并成一条（方向安全：只会少报）。
4. **构造释放的成员在释放后不得再被写**——这一条是保守的：写回**同一块**时
   仍会被判成「另一块」⇒ 少报，不会误报。
5. **CWE-415 还剩的静默桶**分属别的机制：全局变量（流 45 / 68）、容器（流 72 / 73）、
   控制流（流 12）。
6. **runner 没把 include 路径交给解析器**（`includePaths()` 这个钩子存在但**没接线**）
   ⇒ 语料里**类声明在头文件**的形状，类的字段表都是空的。
   本轮绕开了它（用类字段键），但**别的**依赖类字段的规则仍受它影响。
7. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
8. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
9. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
