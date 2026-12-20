# R344：类没声明 `operator=` ⇒ 隐式的那一个共享成员 ⇒ 析构释放两次

## 主题

CWE-415 是「重复释放」。本轮补的是 R343 的**孪生**形状：拷贝构造的对面是
**赋值运算符**。类**没有**声明 `operator=` 时，编译器会补一个，而它**逐个
复制成员**；成员里那个**指针**是按值复制的，于是赋值之后两个对象**持有同一
块内存**，两个析构各释放一次。

Juliet 的 CWE-415 `no_assignment_op` 家族正是这个形状：

- 坏侧 `BadClass` 有拷贝构造，但**没有** `operator=` ⇒ `badClassObject2 =
  badClassObject1;` 走**隐式**的赋值运算符 ⇒ 共享 `data`；
- 好侧 `GoodClass` **有** `operator=`，而且里面 `new` 了新缓冲（深拷贝）。

该家族在旧引擎上**整族沉默**（R343 的遗留里记着「那一族的坏侧形状需要单独
看」——本轮看了，它确实该报）。

## 形状

```cpp
class BadClass {
public:
    BadClass(const char *data) { this->data = new char[...]; ... }
    ~BadClass() { delete [] data; }
    BadClass(BadClass &other) { this->data = new char[...]; ... }  // 拷贝构造
    // 没有 operator=
private:
    char *data;
};

void bad() {
    BadClass badClassObject1("One"), badClassObject2("Two");
    badClassObject2 = badClassObject1;   // 隐式赋值运算符
}
```

## TAC 里已经有的东西

本轮**没有改 IR**——所需的事实 TAC 全都带着（实测，见下）：

| 需要的实 | TAC 里的形状 |
| --- | --- |
| 这是一次**整体赋值** | `Assign`，目标是 `b#1`、源是 `a#0`，两边类型都是 `struct BadClass{char* data}` |
| 这个类**有**哪些成员 | 对象的类型 `struct BadClass{char* data}` ⇒ `fieldNames = [data]` |
| 类**有**哪些方法 | `TacFunction.enclosingClass()`；析构是名字为 `~BadClass` 的那个 |
| 类**声明了赋值运算符**吗 | 叶子名就是 `operator=` 的那个方法 |
| 析构**释放了成员**吗 | 析构里的 `delete[] data_0` ⇒ 释放的变量名就是成员名 |

实测（`AssignProbe344`，坏侧）：

```
FN BadClass | qualified=ns::BadClass | class=BadClass
   PARAM data type=char*
FN ~BadClass | qualified=ns::~BadClass | class=BadClass
   FREE data_0 type=char* array=true
FN BadClass | qualified=ns::BadClass | class=BadClass
   PARAM badClassObject type=struct BadClass{char* data}&
FN bad | class=null
   ALLOCA badClassObject1 type=struct BadClass{char* data} fields=[data]
   CALL BadClass -> badClassObject1_0 args="One"
   CALL BadClass -> badClassObject2_0 args="Two"
   ASSIGN badClassObject2_1 <- badClassObject1_0
```

好侧（`no_assignment_op_01_good1.cpp`）多一个方法：

```
FN operator= | qualified=ns::operator= | class=GoodClass
   PARAM goodClassObject type=struct GoodClass{char* data}&
```

而好侧的 `good1()` 里**赋值语句降成了同一个形状**（`Assign`）——**TAC 分不出
是编译器的还是用户写的**，两者的差别**只在类有没有声明 `operator=`**。

## 根因（第一版）：按 `alloca` 建的「函数的对象表」漏掉了第二个对象

第一版把「这个函数声明了哪些对象」问成了「这个函数 `alloca` 了哪些结构体」。

问不出来——**前端只给同类局部对象的第一个发 `alloca`**：

```
ALLOCA badClassObject1 type=struct BadClass{char* data} fields=[data]
CALL BadClass -> badClassObject1_0 args="One"
CALL BadClass -> badClassObject2_0 args="Two"     <- badClassObject2 没有 alloca
ASSIGN badClassObject2_1 <- badClassObject1_0
```

于是按 `alloca` 建的表里**只有 `badClassObject1`**，而规则要找的**目标**
（`badClassObject2`）查不到 ⇒ 第一版**一条都没报**。

这不是「规则的错」，是**读取器的错**：`alloca` **不是**函数的对象清单。

## 修法

1. **共享读取器**（`ParamReads.declaredNames(TacFunction)`）：函数**声明**了
   哪些变量，判据是**定义**——某条指令定义了它（`ParamReads.targetOf`）。
   - 形参**不算**：函数没有创建它，而且两个引用可能**是同一个对象的两个
     名字**（那就不是「两个对象之间的赋值」）；
   - 名字取**基名**（`b_0` 与 `b_1` 是同一个对象 `b`）。

2. **`DoubleFreeChecker.localObjects`** 改用它 ⇒ 「函数的对象表」只有**一个**
   读取器，R343 的拷贝构造规则与 R344 的赋值规则**共用**。

3. **规则本身**（`DoubleFreeChecker.reportImplicitAssignmentDoubleFrees`）：
   - 找出**整体赋值**：`Assign`，目标与源都是**这个函数声明的**、**同类**的
     对象；
   - 两个对象**不是同一个**（自赋值是安全的：编译器的 `operator=` 会跳过）；
   - 类**没有**声明 `operator=`；
   - 类的析构 `~C` **释放了成员**（释放的变量名在 `C` 的成员名里，且那个变量
     的类型是**指针**）；
   - ⇒ 报告一条 `DOUBLE_FREE`，落点在**赋值语句**上（共享发生的地方）。

   类的**方法表**用 `enclosingClass()` 建，并给**行外定义**的成员函数兜底：
   前端只对构造/析构做行外回退，**行外定义的 `operator=` 的
   `enclosingClass()` 是空的**——不看限定名就会把「用户自己写了 `operator=`」
   的类误判成「没写」。

## 测量

### 矩阵两侧 A/B（450 个半格）

旧侧 = HEAD（R343）的引擎（`DoubleFreeChecker` + `ParamReads`）编译进新树，
测试树两侧相同。

| | OLD | NEW |
| --- | --- | --- |
| `c415-r344-implicit-assignment-operator-report` | 0 | **1**（落在 `f`） |
| `c415-r344-self-assignment-report` | 0 | **1**（落在 `f`） |
| `c415-r344-destructor-without-member-release-report` | 0 | **1**（落在 `f`） |
| `c415-r344-out-of-line-assignment-operator-report` | 0 | **1**（落在 `f`） |
| 四个安静半边 | 0 | 0 |
| 其余 442 个半格 | — | 逐格相同 |

**SAME 446 / CHANGED 4**，变的四个正是本轮的靶子。**R343 的各格逐位不动**
（共享读取器没有动到拷贝构造规则）。

每个报告半边是 **1** 条（探针实测）：赋值语句本身报一条。

四个安静半边各是一道门：类声明了自己的 `operator=`（深拷贝）、赋值是**自
赋值**（编译器的 `operator=` 会跳过）、析构**不释放成员**（没有块可释放
两次）、`operator=` **行外定义**（限定名兜底）。

**旧侧跑矩阵回归：恰好 1 红** —— `c415-r344-implicit-assignment-operator-report`
在旧引擎上产出 0 条、钉住 1 条。新侧全绿。

### 语料两侧 A/B（11 个文件 / 8 个桶 / 1 个家族）

能动的家族：CWE-415（driver 的注册表是 `doubleFreeOnly`）。抽样按
**shape × flow 铺开**：本轮的靶子 `no_assignment_op`，加上 R343 的靶子
`no_copy_const`（**看共享读取器有没有动到它**），同族的类形状
（`new_delete_class` / `new_delete_wchar_t`）与 C 形状
（`malloc_free_char` / `new_delete_int64_t` / `new_delete_array_char`）。

| 桶 | OLD | NEW |
| --- | --- | --- |
| `no_assignment_op_00` | 沉默 | **`DoubleFree/BAD ×1`** |
| 其余 7 个桶 | — | 逐桶相同 |

**SAME 7 / CHANGED 1**。

- **没有一条新增落在好侧。** 唯一的新增落在 `ns::bad` 上；好侧
  （`ns::good1`）零命中——它声明了自己的 `operator=`。
- **没有丢真阳性。** 其余 7 个桶逐桶相同，其中 `no_copy_const_00`（R343 的
  靶子）仍是 1 条坏侧真阳性 ⇒ 共享读取器没有削弱 R343 的规则。

### 整个 CWE-415 家族的普查（985 个桶）

抽样之外，还把**整个 CWE-415 家族**（985 个 shape × flow 桶，1730 个文件）
普查了一遍，两侧逐桶比：

**SAME 984 / CHANGED 1** —— 变的只有 `no_assignment_op_00`，新增 1 条坏侧
真阳性（消息：`class BadClass declares no assignment operator, so the
assignment shares the member 'data' and the destructor releases it twice`），
其余 984 个桶逐条相同。这说明本轮的规则**没有**在别的类形状上乱报。

### 模块套件与闸门

| | 结果 |
| --- | --- |
| `fathom-dfa` 套件（新侧） | 2442 找到 / 3 跳过 / **2436 成功 / 0 失败**（R343 是 2433 找到 / 2427 成功） |
| `fathom-dfa` 套件（旧侧） | 2442 找到 / 3 跳过 / 2431 成功 / **5 失败**——1 个矩阵回归方法 + 4 个新报告格，**其余逐条相同** |
| `fathom-main` 套件（两侧） | 105 找到 / 0 跳过 / **105 成功 / 0 失败** |
| mini-case 闸门 | 1004 例 0 失败；cases 970（as-expected **933** / known-gaps **30** / known-false-positives **7**） |
| 闸门基线 | 962 → **970**（+8 全是 as-expected；gap 与 FP 一个没动）⇒ 复跑 **GATE PASSED** |

### 没有跑的

- **没有跑全量语料**（只跑了 CWE-415 一个家族的普查，和 11 个文件的
  抽样）。其余家族没跑。

## 遗留

- **类的索引按叶子名建**（`enclosingClass()`），不是按**限定名**建。
  两个命名空间里各有一个同名类时会并成一条。方向是**安全**的：并成一条
  只会让规则**少报**，不会**多报**。
- **析构在 TAC 里没有调用点**：本轮按「局部对象离开作用域 ⇒ 析构会跑」
  推的。要更准就得建模对象的生存期。
- **行的定义**在 TAC 里**拼写不一致**：类体内的 `operator=` 的限定名是
  `ns::operator=`，**行外**定义的是 `Holder::operator =`（**等号前面有空格**）。
  本轮按**叶子名**（两种拼写都是 `operator=`）认它，所以不受影响；但别的
  地方要拿限定名做比较的话，得知道这件事。
- **基类的 `operator=`** 没有建模：派生类的隐式赋值会调用基类的拷贝赋值，
  本轮的判据只看**本类**有没有声明 `operator=`。
- **析构里释放的成员是靠变量名认的**（`delete[] data_0` 里的 `data`）。
  IR 的 `insertvalue` / `extractvalue` 只带**序号**，成员名只出现在
  `TacType.Struct` 里；本轮用的是类型里的名字，够用，但不是显式事实。
- **`operator=` 写成别的形状**（比如 `operator=(const Holder&)` 的**重载**、
  或者返回 `Holder` 而不是 `Holder&`）本轮不区分——只看**有没有**这个名字
  的成员。
