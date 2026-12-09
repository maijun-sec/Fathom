# R257 — CDT 后端的构造调用叫「ctor#变量名」

> R256 在文档第 11 节记下了这个洞：**本轮修**。
> 修法不是新发明：R119-2 当年试过用变量的类型取名，因为**标准库**的类
> （`std::ofstream`）类型落回 `int` 而放弃；
> 但**同一个翻译单元里声明的类**是已知的——类型就是 `struct witharg{...}`，
> 名字就是构造函数在 TAC 里的名字。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 构造调用叫什么 | 叫 **`ctor#<变量名>`**（`struct witharg c(3);` → `"ctor#c"`）——**这个名字不属于任何函数** |
| 后果 | 构造函数的**函数体在调用图上不可达**：TAC 里的构造函数叫 `witharg`，调用叫 `ctor#c`，两者对不上 |
| 根因 | `InitializerTranslator.applyConstructor` 用**变量名**拼被调用者名 |
| 为什么 R119-2 放弃过 | 它试的是 `target.type().name()`，而 `std::ofstream` 的类型**不在 classpath 上** ⇒ 落回 `int` ⇒ 名字会变成 `ctor#int` |
| 为什么现在能做 | 那条理由**只对标准库成立**。翻译单元里声明的类，类型是**已知的**（`struct witharg{int v}`） |
| 修法 | 类型已知 ⇒ 被调用者叫**类名**；类型未知（标准库）⇒ 保持原来的 `ctor#<变量名>` |
| 与 clang 后端 | 一致。clang 侧修好后是 `call_0 = "witharg"() [this=c_0]` |
| 门禁 | `R257CdtConstructorNameTest` |

---

## 1. 证据

### 1.1 修前

```cpp
struct witharg { int v; witharg(int x) { v = x; } ~witharg() { } };
int use() {
    struct witharg c(3);
    return c.v;
}
```

CDT 后端的 TAC：

```
function witharg(x_0) {
  entry:
    // function witharg entry (qualified=witharg, mangled=witharg(int))
    v_0 = x_0
    nop
    return
  exit:
}
function use() {
  entry:
    c_0 = alloca struct witharg{int v}, c
    c_0 = "ctor#c"(3)          // ← 叫的是变量名，不是类名
    ...
}
```

⇒ 构造函数在 TAC 里叫 **`witharg`**，调用它的是 **`ctor#c`**。
两个名字对不上 ⇒ **构造函数的函数体不可达** ⇒
凡是「构造函数里写字段、别处读字段」的数据流，在 CDT 后端上根本不存在。

### 1.2 修后

```
    c_0 = alloca struct witharg{int v}, c
    c_0 = "witharg"(3)         // ← 与函数同名，函数体可达
```

---

## 2. 为什么 R119-2 的结论只对了一半

R119-2 的原话（`InitializerTranslator.applyConstructor` 的注释）：

> The TAC builder does not have FQN resolution for C++ types (the `std::`
> namespace is not in the classpath), so the `target.type()` falls back to
> `int` (the default for an unrecognised type). The callee name would have
> been "ctor#int", which is no better than the old "ctor#out".

这句话**对标准库成立**，对**翻译单元里声明的类不成立**：

| 声明 | 目标变量的 TAC 类型 | 类名可得？ |
|---|---|---|
| `struct witharg c(3);` | `struct witharg{int v}` | **可得** ⇒ `witharg` |
| `std::ofstream out("f");` | 未知（落回 `int`） | 不可得 ⇒ 保持 `ctor#out` |

⇒ 所以这次的修法是**有条件的**：类型已知就用类名，类型未知就保持原样。
**没有把「标准库那条路」说成修好了**——它需要类型求解器，是 R119+ 那一摊更大的工程。

---

## 3. 与 clang 后端的对齐

R256 修好之后，clang 后端同一个源文件的 TAC 是：

```
c_0 = alloca struct witharg{int v}, c
call_0 = "witharg"() [this=c_0]     // 构造调用
call_6 = "~witharg"() [this=c_0]     // 析构调用
```

两个后端现在**对构造调用说的是同一个名字**（类名），
对析构调用也是（`~<类名>`）。

---

## 4. 这一轮**没有**修的（同一个洞的另外两半）

### 4.1 隐式默认构造调用整个缺失

```cpp
struct plain { int v; plain() { v = 0; } ~plain() { } };
int use() { struct plain b; ... }
```

CDT 后端的 TAC 里，`b` 只有 `alloca`，**没有构造调用**。

**根因与 clang 侧不同**：CDT 的 AST 把声明的**类型**与**初始值**分成两个访问器，
不存在「取错子节点」的问题；但 CDT 也**不把隐式默认构造暴露成一个表达式**
⇒ 翻译器**根本看不到**这次调用。

⇒ 要修得**合成**：类类型、没有初始值的局部变量 ⇒ 补一次默认构造调用。
需要先知道「这个类有没有无参构造函数」⇒ 要在 TU 里找那个类 ⇒ 比本轮这一处大。

### 4.2 标准库类的构造调用仍是占位名

`std::ofstream out("file.txt");` 在 CDT 后端是：

```
out_0 = "ctor#out"("file.txt")
```

类型不在 classpath 上 ⇒ 类名不可得 ⇒ 保持占位名。
这需要类型求解器（FQN / classpath 解析），是 R119+ 那一摊。

---

## 5. 门禁

`R257CdtConstructorNameTest`：C++ 类 + 带参直接初始化 ⇒
构造调用的被调用者**是类名**，且**不再以 `ctor#` 开头**。

（同一个洞的另外两半还没有门禁——它们还没修。）
