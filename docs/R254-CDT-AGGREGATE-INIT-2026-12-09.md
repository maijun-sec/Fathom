# R254 — CDT 后端的三处「值不对」

> R245 补的是 **clang 侧**的聚合初始化；**CDT 侧一直没补**。
> 这一轮把 CDT 侧的三处实测出来的值错误修掉：
> 结构体初始化列表**整体赋值**、复合字面量**整个丢掉**、`sizeof...(pack)` **报未知运算**。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 结构体初始化 `struct S s = {1, 2};` 的值对吗 | **不对**。旧行为 `s_0 = 1; s_0 = 2` ⇒ `s.a` 和 `s.b` **都是 2**（读成 2+2，不是 1+2） |
| 复合字面量 `(int[]){1,2,3}` 呢 | **丢了**。值是 0，数组是空的 |
| `sizeof...(args)` 呢 | CDT 报「unknown unary op 16」⇒ 降成常量 0，**整个可变参数模板被记成一次丢失** |
| 影响面 | **Juliet 全部指标**——语料里到处是结构体初始化 |
| 根因 | `InitializerTranslator.applyList` 对**每个子句都把整个对象赋值一次**；`ExpressionTranslator` 不认 `IASTTypeIdInitializerExpression`；`UnaryOperator.fromKind` 少一个 case |
| 降级语义怎么定 | 前两处是**丢了**（`degraded`）⇒ 修好；第三处是**懂了但 TAC 表示不了**（`limited`）⇒ 保留 `limited:` + 不透明值 |
| gap 清单 | **51 → 49 行**；两条 cdt `weak` 行消失，剩下 49 行**全部是 parse 行**（解析器自身的边界） |

---

## 1. 怎么发现的：探针，不是读代码

三处都不是「读代码看出来的」，是**把 TAC 打出来看出来的**。

探针 `%TEMP%/cdtprobe/CdtProbe.java` 用 CDT 后端把一段源码译成 TAC 并打印。
下面每一对「修前 / 修后」都是探针的原始输出。

---

## 2. 洞 1：结构体初始化列表被整体赋值

### 2.1 修前

```c
struct S { int a; int b; };
int use(void) { struct S s = {1, 2}; return s.a + s.b; }
```

```
s_0 = alloca struct S{int a, int b}, s
s_0 = 1
s_0 = 2                 // ← 整个对象又被赋值了一次
field_0 = extractvalue s_0, 0
field_1 = extractvalue s_0, 1
binop_0 = field_0 + field_1
```

**两个成员读的是同一个 `s_0`** ⇒ `s.a` 是 2、`s.b` 也是 2 ⇒
`return s.a + s.b` 算出来是 **4**，而源码写的是 **3**。

⇒ **语料里每一个「结构体初始化后读成员」的地方，值都是错的**，
而且错的方向是「越大」——这会直接放大溢出类检查器的误报与漏报。

### 2.2 根因

`InitializerTranslator.applyList` 的循环体对**每个子句**做的是
「把整个 `target` 赋成这个子句的值」：

```java
for (int i = 0; i < clauses.length; i++) {
    IASTInitializerClause c = clauses[i];
    if (c instanceof IASTExpression e) {
        // ... 把整个 target 赋成 e 的值
    }
}
```

而后端**分不出**这是一个聚合还是一个标量列表——
CDT 的 `IASTInitializerList` 本身不带类型，
聚合的类型信息要从**被初始化变量的类型**上拿。

### 2.3 修法

`InitializerTranslator.applyList` 先看目标的类型：

* `TacType.Struct` ⇒ 走新的 `applyAggregate`：**每个子句写进对应成员**；
* `TacType.Union` ⇒ 只写**第一个成员**（C 标准行为，不是丢失）；
* 其余 ⇒ 原来的标量列表行为。

`applyAggregate` 用 `InsertValue` 写成员，**每次写完按变量名重新版本化**
（`ctx.freshVersion(name, type)`）——这与既有的成员赋值 `s.a = x` 是同一个形状，
所以后面读这个对象能看见初始化器写进去的东西。

子句的值由新的 `clauseValue` 求：子句可以是表达式，也可以是**嵌套的初始化列表**
（`struct Outer { struct Inner in; }`）⇒ 嵌套列表构造出**成员自己的值**，
而不是把持有它的那个对象整个覆盖掉。

### 2.4 修后

```
s_0 = alloca struct S{int a, int b}, s
s_1 = insertvalue s_0, 1, 0
s_2 = insertvalue s_1, 2, 1
field_0 = extractvalue s_2, 0
field_1 = extractvalue s_2, 1
binop_0 = field_0 + field_1
```

⇒ `s.a = 1`、`s.b = 2`、`1 + 2` ✓

---

## 3. 洞 2：复合字面量被丢掉

### 3.1 修前

```c
int use(void) { int *p = (int[]){1, 2, 3}; return p[0] + p[2]; }
```

```
// degraded: unhandled expression type: CPPASTTypeIdInitializerExpression
unhandled_0 = 0
p_0 = unhandled_0
gep_0 = gep p_0, 0
load_0 = *(gep_0)
```

⇒ 整个数组**是空的**，读出来的值是程序里从来没有的 0。

### 3.2 修法

`ExpressionTranslator.translateTypeIdInitializer` 处理
`IASTTypeIdInitializerExpression`（CDT 把复合字面量
`(int[]){1,2,3}` 和带类型 id 的初始化 `int[]{1,2,3}` 都报成它）：

* 用**类型 id 的类型**建一个临时量；
* 把 `tdi.getInitializer()` 交给 `InitializerTranslator.apply` 填进去。

⇒ 数组形状交给 `InitializerTranslator` 的数组分支，元素值就是源码写的值。

### 3.3 修后

```
compound_0[0] = 1
compound_0[1] = 2
compound_0[2] = 3
p_0 = compound_0
gep_0 = gep p_0, 0
load_0 = *(gep_0)
```

⇒ `p[0] = 1`、`p[2] = 3` ✓

---

## 4. 洞 3：`sizeof...(pack)`

### 4.1 修前

```cpp
template <typename... Args> int v(Args... args) { return sizeof...(args); }
```

```
// degraded: unknown unary op 16 lowered to constant 0 (v1.2.5)
return 0
```

⇒ 整个可变参数模板在覆盖矩阵里被记成**一次丢失**。

### 4.2 修法与降级语义

`UnaryOperator.fromKind` 补 `case IASTUnaryExpression.op_sizeofParameterPack: return PACK_SIZE;`
——**op 16** 在 CDT 的 `IASTUnaryExpression` 常量表里是 `op_sizeofParameterPack`。

`ExpressionTranslator.translateUnary` 新增 `PACK_SIZE` 分支。

这一处**不是「丢了」，是「懂了但 TAC 表示不了」**：
`sizeof...(args)` 的值是**实参个数**，属于**实例化**，
不属于被分析的**模板模式**——模板里没有那个数。

⇒ 按 R247 定的语义降级为 `limited:` + 不透明值，**不是 `degraded:`**：
模式本身是完整的，只是这个数要等实例化才有。

### 4.3 修后

```
// limited: sizeof of a parameter pack lowered to an opaque value
return 0
```

---

## 5. gap 清单

| | 行数 | SHA256 |
|---|---|---|
| R253 | 51 | `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B` |
| R254 | **49** | `70889CB654CB46AF84E9E041E67EC7468399E408EFB1861E1B2A671D3A83C184` |

消失的两行：

```
C99.COMPOUND_LITERAL	cdt	weak	...
CPP11.VARIADIC_TEMPLATE	cdt	weak	...
```

剩下 **49 行全部是 `parse` 行**（43 条 cdt parse + 6 条 clang parse）
⇒ **feature 语料里「我们自己的问题」已经清零**，
剩下的都是**两个解析器自身不支持的语法**——
按用户定的边界（「clang、eclipse cdt 所支持的」），这些是**已记录的 gap 行**，
不是要靠改翻译器去突破的。

---

## 6. 门禁

- `mvn -o -pl fathom-clang,fathom-tac -am test`：**BUILD SUCCESS**
  （tac 模块 318 项、clang 模块 124 项，全绿）。
- gap 清单重生成 ⇒ 49 行，两条 cdt `weak` 行消失。

---

## 7. 已知仍未解决的（不在本轮）

- **全局变量的初值没写进去**（R245 §4.3）：两个后端**一致地**不填，不是分歧。
- **引用参数的写穿没做**（R245 §4.2）：别名问题，留给专门一轮。
- **CDT 的重载绑定**：同 TU 内按叶子名绑定（与 clang 侧同病）。
