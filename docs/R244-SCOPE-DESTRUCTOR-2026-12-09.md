# R244 — 局部对象：作用域结束就析构

> R243 补上了 `delete p` 的析构。
> 但局部对象**根本没有 `delete`**——它的析构是**作用域结束时自动发生的**。
> 那条路**还是断的**。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 局部对象的析构函数会被调用吗 | **会了**（本轮补上的） |
| 什么时候调用 | **作用域结束**时——不是「函数结束时」 |
| `return` 呢 | `return` **离开所有作用域** ⇒ 所有还活着的对象都析构 |
| 析构顺序 | **构造的逆序**（C++ 的规矩） |
| 按值传进来的对象参数 | 那是**被调方自己的副本** ⇒ 在函数最后析构（比局部变量**更晚**） |
| 「对象根本没构造」的情况 | 不会误析构——析构调用跟着**作用域**走，不跟着「函数末尾」走 |
| IR 版本变了吗 | **变了**。TAC 的形状变了 ⇒ `IR_VERSION` → `r244` |

---

## 1. 起点：析构函数还是死代码

```c++
class T {
public:
    char buf[64];
    ~T() { buf[0] = 0; }
};
void f() {
    T t;
    t.buf[0] = 1;
}
```

`~T()` 在 TAC 里（析构函数本身被翻译了），但**没有人调它**。

现代 C++ 里 RAII 是主流写法——局部对象的析构**才是**析构函数最常被调用的地方。
它不可达，等于**析构函数里的代码整段扫不到**。

---

## 2. 这一轮做了什么

### 2.1 作用域栈

C++ 的规则是「对象在**它的作用域**结束时被析构」，所以析构必须跟着**作用域**走，
不能跟着「函数末尾」走——否则会**析构一个根本没构造出来的对象**：

```c++
void f(int x) {
    if (x) {
        T t;      // x 为假时，t 根本不存在
    }
}
```

`ClangTranslator` 新增 `objectScopes`：一个**作用域栈**，每个块压一层。
对象在**声明它的那个作用域**里登记。

### 2.2 三个析构时机

| 时机 | 谁调用 | 析构谁 |
|---|---|---|
| 块结束 | `destroyScopeObjects` | **这个块**声明的对象 |
| `return` | `destroyAllObjects` | **所有**还活着的对象（`return` 离开每一个作用域） |
| 函数结束 | `destroyParameterObjects` | 按值对象参数的**副本** |

顺序都是**构造的逆序**。

### 2.3 「`return` 之后的块」不析构

TAC 里 `return` 之后有一个块（`after_return_N`）——
那是**函数返回之后的代码**，C++ **根本到不了那里**。

不在那里析构，析构函数才**不会被跑两遍**（返回那条路已经析构过了）。

### 2.4 一个真 bug（改的过程中撞见的）

第一版把作用域的对象列表在 `return` 时**清空**了。结果：

```c++
int f(int x) {
    T t;
    if (x) { return t.v; }   // 这条路析构了 t，并把列表清空
    return t.v;              // 合并路径上：列表空了 ⇒ 没析构
}
```

**合并路径上的那个 `return` 没析构。**

⇒ 析构时**不清空**作用域的列表：返回那条路析构了它，
但**落到作用域末尾那条路**还没析构——那条路在作用域结束时析构。
清空会让那条路**什么都不析构**。

---

## 3. 端到端的样子（实测）

```c++
int g() {
    T a;
    { T b; b.v = 2; }
    return a.v;
}
```

```
function g() {
  entry:
    a_0 = alloca struct T{int v}, a
    call_0 = "T"() [this=a_0]
    b_0 = alloca struct T{int v}, b
    call_1 = "T"() [this=b_0]
    // field v: ordinal 0
    gep_0 = gep b_0, 0
    *(gep_0) = 2
    nop
    // destructor ~T runs on the object
    call_2 = "~T"() [this=b_0]      ← 内层作用域结束，析构 b
    // field v: ordinal 0
    gep_1 = gep a_0, 0
    load_0 = *(gep_1)
    // destructor ~T runs on the object
    call_3 = "~T"() [this=a_0]      ← return，析构 a
    return load_0
```

两条返回路径**各自**析构：

```
  if_then_1:
    ...
    call_1 = "~T"() [this=t_0]      ← 这条路析构
    return load_0
  if_merge_2:
    ...
    call_3 = "~T"() [this=t_0]      ← 那条路也析构
    return load_1
```

循环里的对象，析构调用**在循环体里**——所以**每轮都析构**：

```
  for_body_2:
    t_0 = alloca struct T{int v}, t
    call_0 = "T"() [this=t_0]
    ...
    // destructor ~T runs on the object
    call_1 = "~T"() [this=t_0]
    goto for_step_3
```

（这一条**不是**缺口：析构跟着**作用域**走，循环体就是一个作用域。）

---

## 4. 测试

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R244ScopeDestructorTest.java`（4 项）：

| 测试 | 钉住的事 |
|---|---|
| `aLocalObjectIsDestroyedWhenItsScopeEnds` | 局部对象**被析构** |
| `aReturnDestroysTheObjectBeforeTheReturn` | 析构在 `return` **之前** |
| `theObjectsAreDestroyedInTheReverseOrderOfConstruction` | **逆序**析构（内层先） |
| `everyPathThatLeavesTheFunctionDestroysTheObject` | 两条离开函数的**路都**析构 |

---

## 5. 回归

| 范围 | 结果 |
|---|---|
| `fathom-clang` | **111 项**，0 失败 |
| `fathom-dfa` | 见 §6 |
| 覆盖矩阵 | clang **181 OK / 6 PARSE-FAIL** —— 与 R240 基线一致 |
| gap 清单 | 重新生成后与签入版**逐字节一致**（SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`） |
| 全量 `mvn -o test` | 见 §6 |

**IR 版本变了**：本轮改的是 **TAC 的形状**
⇒ `IR_VERSION` 从 `r243` 升到 `r244`。

---

## 6. 还没做到的

| 缺口 | 现状 | 打算 |
|---|---|---|
| **异常路径** | `throw` 离开作用域时**不析构** | 需要异常边 |
| **全局/静态对象** | 文件作用域的对象**没有**析构调用 | 需要全局存储的析构 |
| **虚析构** | 虚析构按**静态类型**解析 | 需要 vtable |
| **`delete[]` 的逐元素析构** | 数组的每个元素都该析构，TAC 里**只调一次** | TAC 需要循环 |
| **委托构造调用** | libclang 18 **不暴露**它 | libclang 的限制 |
| **重载决议** | TAC 用**名字**认被调方 | TAC 需要带上签名 |
| **CDT 后端** | `this`、继承、静态成员、接收者通道都还没有 | 逐项同步 |

---

## 7. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java` | 新增作用域栈 `objectScopes`、按值参数副本 `parameterObjects`；新增 `recordLocalObject`、`destroyScopeObjects`、`destroyAllObjects`、`destroyParameterObjects`、`canDestroy`、`destroyObject`；块结束时析构本作用域、`return` 前析构所有还活着的对象 |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R244ScopeDestructorTest.java` | 新增（4 项） |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacProgram.java` | `IR_VERSION` → `r244` |
