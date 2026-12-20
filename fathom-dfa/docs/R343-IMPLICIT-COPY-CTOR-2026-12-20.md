# R343：类没声明拷贝构造 ⇒ 隐式的那一个共享成员 ⇒ 析构释放两次

## 主题

CWE-415 是「重复释放」。本轮补的是**类成员**这一形状：类**没有**声明拷贝
构造时，编译器会补一个，而它**逐个复制成员**；成员里那个**指针**是按值
复制的，于是拷贝对象和原对象**持有同一块内存**，两个析构各释放一次。

Juliet 的 CWE-415 `no_copy_const` 家族正是这个形状：

- 坏侧 `BadClass` 只有**一个**构造（`BadClass(const char *)`）；
- 好侧 `GoodClass` 有**两个**：值构造 + 一个按引用接收同类、**复制内容**
  的拷贝构造。

该家族在旧引擎上**整族沉默**。

## 形状

```cpp
class BadClass {
public:
    BadClass(const char *data) { this->data = new char[...]; ... }
    ~BadClass() { delete [] data; }
private:
    char *data;
};

void bad() {
    BadClass badClassObject("One");
    BadClass badClassObjectCopy(badClassObject);   // 隐式拷贝构造
}
```

## TAC 里已经有的东西

本轮**没有改 IR**——所需的事实 TAC 全都带着（实测，见下）：

| 需要的实 | TAC 里的形状 |
| --- | --- |
| 这是一次**拷贝构造** | `Call`，被调用者是**字符串常量** `"BadClass"`，唯一实参是同类对象 |
| 这个类**有**哪些成员 | 局部对象的 `alloca` 类型 `struct BadClass{char* data}` ⇒ `fieldNames = [data]` |
| 类**有**哪些方法 | `TacFunction.enclosingClass()`；析构是名字为 `~BadClass` 的那个 |
| 类**声明了拷贝构造**吗 | 名字是类名、且**第一个形参是类本身**（按值或按引用）的方法 |
| 析构**释放了成员**吗 | 析构里的 `delete[] data_0` ⇒ 释放的变量名就是成员名 |

实测（`ClassProbe343`）：

```
FN BadClass | qualified=ns::BadClass | class=BadClass
   PARAM data type=char*
FN ~BadClass | qualified=ns::~BadClass | class=BadClass
   FREE data_0 type=char* array=true
FN bad | class=null
   ALLOCA badClassObject type=struct BadClass{char* data} fields=[data]
   CALL BadClass -> badClassObject_0 args="One"(-)
   ALLOCA badClassObjectCopy type=struct BadClass{char* data} fields=[data]
   CALL BadClass -> badClassObjectCopy_0 args=badClassObject_0(struct BadClass{char* data})
```

好侧多一个 `GoodClass`，形参是 `struct GoodClass{char* data}&`——**这就是
两者唯一的差别**，而且完全在 TAC 里。

## 根因（第一版）：store 的函数索引按叶子名建

第一版实现把「这个类声明了拷贝构造吗」问成了「store 的索引里有没有一个
形参是类本身的构造」。问不出来——**store 的函数索引按叶子名建**：

```java
// InMemoryGlobalTACStore.newId
return new GlobalFunctionId("file:" + sourceFile, fn.name());
```

而**构造的叶子名就是类名**：值构造 `Holder(const char *)` 与拷贝构造
`Holder(Holder &)` 都是 `Holder` ⇒ 同一个 id ⇒ `store.function(id)` 只
返回**第一个** ⇒ **拷贝构造（第二个）对任何规则都不可见**。

第一版因此在**好侧也报了**（把好类当成了没声明拷贝构造的类）。

## 修法

1. **从 catalog 读程序，而不是从 store 的索引读。**
   `store.catalog().distinctEntries()` 给出每个翻译单元，单元的
   `program().functions()` 给出**全部**函数——两个构造都在。
   （索引仍然用于别的用途，这里只是不再拿它当「程序里有哪些函数」的
   答案。）

2. **规则本身**（`DoubleFreeChecker.reportImplicitCopyDoubleFrees`）：
   - 找出**拷贝构造**：调用目标是字符串常量 `C`，唯一实参是**局部**
     `struct C{...}` 对象；
   - `C` **没有**声明拷贝构造（名字是 `C`、第一个形参是 `C` 本身的方法）；
   - `C` 的析构 `~C` **释放了成员**（释放的变量名在 `C` 的成员名里，且
     那个变量的类型是**指针**）；
   - ⇒ 报告一条 `DOUBLE_FREE`，落点在**拷贝构造**上（共享发生的地方）。

   安静的那一侧有两道门：类声明了自己的拷贝构造（深拷贝），或者析构
   根本不释放成员（没有块可释放两次）。

## 测量

### 矩阵两侧 A/B（442 个半格）

旧侧 = HEAD（R342）的引擎编译进新树，测试树两侧相同。

| | OLD | NEW |
| --- | --- | --- |
| `c415-r343-implicit-copy-constructor-report` | 0 | **1**（落在 `f`） |
| `c415-r343-destructor-without-member-release-report` | 0 | **1**（落在 `f`） |
| 两个安静半边 | 0 | 0 |
| 其余 438 个半格 | — | 逐格相同 |

**SAME 440 / CHANGED 2**，变的两个正是本轮的靶子。

每个报告半边是 **1** 条（探针实测）：拷贝构造本身报一条。

第二格的安静半边（析构不释放成员）是另一道门——没有块，就没有「释放
两次」。

### 语料两侧 A/B（11 个文件 / 8 个桶 / 1 个家族）

能动的家族：CWE-415（driver 的注册表是 `doubleFreeOnly`）。抽样按
**shape × flow 铺开**：本轮的靶子 `no_copy_const`，加上同族的类形状
（`no_assignment_op` / `new_delete_class` / `new_delete_wchar_t`）与 C
形状（`malloc_free_char` / `new_delete_int64_t` /
`new_delete_array_char`）。

| 桶 | OLD | NEW |
| --- | --- | --- |
| `no_copy_const_00` | 沉默 | **`DoubleFree/BAD ×1`** |
| 其余 7 个桶 | — | 逐桶相同 |

**SAME 7 / CHANGED 1**。

- **没有一条新增落在好侧。** 唯一的新增落在 `ns::bad` 上；好侧
  （`ns::good1`）零命中——它声明了自己的拷贝构造。
- **没有丢真阳性。** 其余 7 个桶逐桶相同。

### 整个 CWE-415 家族的普查（985 个桶）

抽样之外，还把**整个 CWE-415 家族**（985 个 shape × flow 桶）普查了
一遍，两侧逐桶比：

**SAME 984 / CHANGED 1** —— 变的只有 `no_copy_const_00`，新增 1 条坏侧
真阳性，其余 984 个桶逐条相同。这说明本轮的规则**没有**在别的类形状上
乱报。

### 模块套件与闸门

| | 结果 |
| --- | --- |
| `fathom-dfa` 套件 | 2433 找到 / 3 跳过 / **2427 成功 / 0 失败**（R342 是 2422 成功） |
| `fathom-main` 套件 | 105 找到 / 0 跳过 / **105 成功 / 0 失败** |
| mini-case 闸门 | 996 例 0 失败；cases 962（as-expected **925** / known-gaps **30** / known-false-positives **7**） |
| 闸门基线 | 958 → **962**（+4 全是 as-expected；gap 与 FP 一个没动）⇒ 复跑 **GATE PASSED** |

### 没有跑的

- **没有跑全量语料**（只跑了 CWE-415 一个家族的普查，和 11 个文件的
  抽样）。其余家族没跑。

## 遗留

- **类的索引按叶子名建**（`enclosingClass()`），不是按**限定名**建。
  两个命名空间里各有一个同名类时会并成一条。方向是**安全**的：并成一条
  只会让规则**少报**，不会**多报**。
- **析构在 TAC 里没有调用点**：本轮按「局部对象离开作用域 ⇒ 析构会跑」
  推的。要更准就得建模对象的生存期。
- **析构里释放的成员是靠变量名认的**（`delete[] data_0` 里的 `data`）。
  IR 的 `insertvalue` / `extractvalue` 只带**序号**，成员名只出现在
  `TacType.Struct` 里；本轮用的是类型里的名字，够用，但不是显式事实。
- **析构函数里的 `this`** 没有建模：析构的参数表是空的，成员是以变量名
  出现的。
- `no_assignment_op` 家族仍然沉默：那一族的赋值运算符是**深拷贝**
  （`operator=` 里 `new` 了新缓冲），所以确实不该报——但它的坏侧形状
  需要单独看，本轮没查。
