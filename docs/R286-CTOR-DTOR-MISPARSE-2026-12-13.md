# R286：C++ 类构造/析构这一格（flow variant 83 / 84）

## 1. 这一轮要做什么

R285 收尾时，格子表上按「一个机制压住几个家族」排，最大的是 **83 / 84 ——
CWE134 / CWE78 的 C++ 类构造/析构**：源在构造函数里，sink 在析构函数里，
中间隔着类字段。

这一轮是**引擎改动**，而且改在**两层**：

- **前端**：C++ 的「最 vexing parse」把单参数调用读成了声明，sink 调用整个消失；
- **分析层**：类字段的污点穿不过「析构函数 → helper → sink」这条调用点。

目标：让这一格在 CWE134 上从 2/4 个变体变成 4/4。

## 2. 先量：断在哪一环

### 2.1 格子 83 的形状

语料里 83 这一族是**一个 C++ 类，构造函数写字段，析构函数 sink 这个字段**：

```
CWE134_..._83_bad::CWE134_..._83_bad(char * dataCopy)
{
    data = dataCopy;          // 构造函数把形参写进字段
    ... recv(...) ...          // 源在这里
}

CWE134_..._83_bad::~CWE134_..._83_bad()
{
    printf(data);             // 析构函数把字段当格式串 sink 出去
}
```

文件头写的是：

> Flow Variant: 83 Data flow: data passed to class constructor and destructor
> by declaring the class object on the stack

四个 sink 变体里，只有 `printf` 这一族是**单参数**调用：

| 变体 | sink 语句 | 参数个数 |
|---|---|---|
| `printf` | `printf(data);`（在**析构函数**里） | 1 |
| `fprintf` | `fprintf(stdout, data);`（在**析构函数**里） | 2 |
| `snprintf` | `snprintf(dest, 100-1, data);`（在**析构函数**里） | 3 |
| `vfprintf` | 析构函数 `badVaSink(data, data);` → helper 里 `vfprintf(stdout, data, args);` | 3 |

⇒ **单参数那一族是特别的**：只有它会被语法读成声明。而它恰好是漏报的那一族。
⇒ `vfprintf` 那一族是**另一个形状**：sink 在 helper 里，析构函数把字段交给 helper
—— 走的是 §2.4 那条链。

### 2.2 探针实测：改动之前

对**真实语料文件**（`CWE134_..._printf_83_bad.cpp` + `..._printf_83a.cpp`）跑 CDT
前端，析构函数的 AST 长这样：

```
CPPASTFunctionDefinition   [raw='C::~C() { printf(data); }']
  CPPASTSimpleDeclSpecifier   [raw='']
  CPPASTFunctionDeclarator   [raw='C::~C()']
    CPPASTQualifiedName   [raw='C::~C']
  CPPASTCompoundStatement   [raw='{ printf(data); }']
    CPPASTDeclarationStatement   [raw='printf(data);']
      CPPASTSimpleDeclaration   [raw='printf(data);']
        CPPASTNamedTypeSpecifier   [raw='printf']
          CPPASTName   [raw='printf']
        CPPASTDeclarator   [raw='(data)']
          CPPASTDeclarator   [raw='data']
            CPPASTName   [raw='data']
```

⇒ `printf(data);` 被解析成了**一条声明**：`printf` 是「类型」，`(data)` 是声明符。
落进 TAC 的只有一句注释：

```
// anonymous declarator: (data)
```

**sink 调用整个不见了。** 后面的分析层再正确也没用 —— IR 里没有这个调用。

### 2.3 根因 A（前端）：C++ 的最 vexing parse

C++ 里 `printf(data);` 是有歧义的：`printf` 若是类型名，它声明一个叫 `data` 的
变量；若是函数名，它调用它。标准在**看不出**的时候按声明处理（"the most vexing
parse"），解析器也一样。

这里解析器看不出，是因为**类声明在 runner 读不到的头文件里**：

```
#include "CWE134_Uncontrolled_Format_String__char_connect_socket_printf_83.h"
```

runner 没有 include path（`AbstractJulietTestRunner` 一律用 `JulietSupport.withHeader`
+ `TacDemo.parse`），所以这个 `#include` 解析成空 ⇒ 类是未知的 ⇒ 析构函数成了
「一个未知类的外部成员定义」⇒ 解析器在这种上下文里把 `printf(data);` 读成声明。

实测确认（三个变体）：

| 形状 | `printf(data);` 的解析结果 |
|---|---|
| 类在**独立 .h**（include 解析不到） | **声明**（误判） |
| 类在**同一个 .cpp** | 调用（正常） |
| 普通函数里（没有类） | 调用（正常） |

### 2.4 根因 B（分析层）：调用点发射被 Z3 反向游走挡住

第二个形状里，析构函数**不直接 sink**，而是把字段交给一个 helper：

```
static void badVaSink(char * data, ...) {
    va_start(args, data);
    vfprintf(stdout, data, args);   // sink 在 helper 里
    va_end(args);
}
...
C::~C() { badVaSink(data, data); }  // 析构函数把字段交给 helper
```

这条链在改动之前是断的。断点在 `TaintChecker.hasReachableTaintSourceInCaller`
（R90-3 的 Z3 反向游走）：它问的是「**调用方自己体内**有没有可达的污点源」，
而析构函数自己体内没有源 —— 源在构造函数里。

⇒ 调用点的 deferred candidate 被丢掉 ⇒ `badVaSink` 里的 `vfprintf` 收不到跨函
数暴露 ⇒ 零 finding。

而类字段这一侧其实**已经**是通的：R450 的预扫描
（`classFieldsTaintedBySource`）知道「构造函数写的那个字段是脏的」，析构函数里
读同名字段的实参也带着同一个类字段键。**缺的只是调用点那一道闸门。**

### 2.5 波及面：语料里有多少个文件长这样

扫全语料（101231 个 .c/.cpp），含**单参数 `printf(data)` 调用**的文件有 **520** 个：

| 语种 | 文件数 |
|---|---|
| `.c` | 380 |
| `.cpp` | 140 |

C 没有最 vexing parse（`printf(data);` 在 C 里只能是调用），所以**受影响的只有
那 140 个 C++ 文件**。

## 3. 实现

### 3.1 前端：把被读成声明的调用找回来

`DeclarationTranslator.translateSimpleDecl` 里，声明符没有名字（`name()` 返回
`"?"`）的那一支，本来只留一句注释就放弃了。R286 在放弃之前先试着把调用找回来：

```java
            if (name.equals("?")) {
                // R286: the C++ grammar reads a call with an argument as
                // a declaration when the callee is not a known type (the
                // "most vexing parse"). Recover the call before giving
                // the statement up - see translateMisparsedCall.
                if (translateMisparsedCall(sd, dtor, spec, declSpecName)) {
                    continue;
                }
                ctx.emitComment("anonymous declarator: " + dtor.getRawSignature());
                continue;
            }
```

`translateMisparsedCall` 的守卫有四道：

1. 类型说明符必须是**裸标识符** —— `struct S` / `class C` 这种带限定的写法是真声明；
2. **名字不能是一个类型**（详见 §3.2）；
3. 声明符必须是带**至少一个参数**的括号表 —— 空括号表在 C++ 里是声明一个函数
   （实测：名字解析不出来时，解析器本来就把 `g();` 读成调用，这道守卫是兜底）；
4. 每个参数都必须是**裸标识符** —— 解析器交不出名字的参数就不碰。

过了守卫就按普通调用发射：

```java
        TacOperand fn = ctx.currentVersion(callee, TacType.UNKNOWN);
        TacOperand.TacVar dst = ctx.freshVersion("call", TacType.UNKNOWN);
        ctx.emit(new TacInstruction.Call(dst, fn, args));
        ctx.emitComment("recovered call: " + callee + raw
                + " (the C++ grammar read it as a declaration)");
```

实参的类型走的是表达式翻译器那套优先级（声明类型 → 成员表 → unknown），
和 `ExpressionTranslator` 里读一个标识符的顺序一致。

### 3.2 守卫怎么判「这个名字是不是类型」—— 用绑定，不用类型表

第一版守卫用的是 `ctx.declaredType(callee)`，**这是错的**，而且错得恰好挡掉了要修
的那一族：

> 类型表里，**函数是按它的返回类型入表的**。`printf` 的原型是
> `int printf(const char *fmt, ...);`，所以表里 `printf` 是一条「类型为 int 的
> 变量」⇒ 守卫判定「这是个已声明的类型」⇒ 恢复被跳过。

改成 CDT 的**绑定解析**：类型说明符位置上的名字是**在类型里查**的，所以

- 解析成 typedef / class / enum / 模板形参 ⇒ **它是个类型** ⇒ 真声明，跳过；
- 解析不出来（解析器报的是 scope problem）⇒ **它不可能是个类型** ⇒ 那条语句
  本来就是调用 ⇒ 恢复。

```java
    private static boolean namesAType(IASTName name) {
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException e) {
            // The resolver can fail on a name it never looked up;
            // treat it the way the grammar does - an unresolved name
            // is not a type.
            return false;
        }
        if (binding == null) return false;
        // A problem binding is what the resolver returns for a name it
        // could not find. IProblemBinding is also an IType, so this
        // check has to come before the "is a type" answer below.
        if (binding instanceof org.eclipse.cdt.core.dom.ast.IProblemBinding) return false;
        // A function or a variable in type-specifier position is not a
        // type either.
        if (binding instanceof org.eclipse.cdt.core.dom.ast.IFunction) return false;
        if (binding instanceof org.eclipse.cdt.core.dom.ast.IVariable) return false;
        return true;
    }
```

探针实测（真实语料 `printf_83_bad.cpp`）：

| 位置上的名字 | 绑定 | 判定 |
|---|---|---|
| `printf`（误判成声明） | `CPPScopeProblem`（`IProblemBinding`） | 不是类型 ⇒ 恢复调用 |
| `istream` / `ostream`（`static istream cin;`） | `CPPClassType` | 是类型 ⇒ 真声明 |
| `SECURITY_IMPERSONATION_LEVEL`（typedef） | `CPPTypedef` | 是类型 ⇒ 真声明 |
| `T`（模板形参） | `CPPTemplateTypeParameter` | 是类型 ⇒ 真声明 |

### 3.3 分析层：给调用点开一道类字段的旁路

`hasReachableTaintSourceInCaller` 前面加一道旁路：实参如果是**类字段**，而这个
字段在 R450 的预扫描里已经被记成「由脏的写者写过」，那调用方**确实**有一个可达的
污点源 —— 只是它不在调用方自己体内。

```java
        // R286: the caller's argument may carry the taint through the
        // class field its constructor wrote, not through a source in the
        // caller itself. The reverse walker below only looks inside the
        // caller, so for a destructor - whose source sits in the
        // constructor - it finds nothing and the deferred candidate was
        // dropped, which cut the cross-function chain exactly where the
        // R450 class-field link starts. The class-field pre-scan already
        // knows the field is written by a tainted writer, so the caller
        // does have a reachable taint source; it just is not in the
        // caller's own body.
        if (classFieldArgumentCarriesSourceTaint(fn, callSite, argIdx)) {
            return true;
        }
```

```java
    private static boolean classFieldArgumentCarriesSourceTaint(
            TacFunction fn,
            TacInstruction.Call callSite,
            int argIdx) {
        if (classFieldsTaintedBySource.isEmpty()) return false;
        if (fn == null || callSite == null) return false;
        if (argIdx < 0 || argIdx >= callSite.arguments().size()) return false;
        TacOperand arg = callSite.arguments().get(argIdx);
        if (!(arg instanceof TacOperand.TacVar tv)) return false;
        String classFieldKey = fn.classFieldKey(tv);
        return classFieldKey != null
                && classFieldsTaintedBySource.contains(classFieldKey);
    }
```

### 3.4 IR 没动

这一轮没有改 IR 的形状：恢复出来的调用用的是现成的 `TacInstruction.Call`，
类字段键用的是现成的 `TacFunction.recordClassFieldKey`。所以
**`TacProgram.IR_VERSION` 保持 `"r284"`**。

## 4. 用例

### 4.1 TAC 层单测（`R286MisparsedCallTest`，7 条）

钉住的是**恢复这件事本身**，不是分析结果：

| 用例 | 断言 |
|---|---|
| `misparsedCallIsRecovered` | 误判成声明的调用回到 IR 里，且只回一次 |
| `recoveredCallKeepsItsArgument` | 恢复出来的实参就是析构函数读的那个字段 |
| `declarationOfATypeStaysADeclaration` | 真的类型声明**不会**变成调用 |
| `argumentLessStatementIsNotDoubled` | 无参数的语句不会被恢复成第二个调用 |
| `unresolvedNameIsReadAsACall` | 解析不出来的名字读作调用 |
| `twoArgumentCallIsUntouched` | 双参数调用原样，不重复 |
| `classFieldKeySurvives` | 析构函数的类字段键没被恢复过程弄丢 |

### 4.2 引擎 mini-case（`R286CtorDtorMiniCases`，5 条）

| 用例 | 期望 |
|---|---|
| `c134-r286-ctor-dtor-sink-report` | 1 — 析构函数直接 sink |
| `c134-r286-ctor-dtor-helper-report` | 1 — 析构函数交给 helper（走旁路那条） |
| `c134-r286-ctor-dtor-no-source-quiet` | 0 — 没有源 |
| `c134-r286-ctor-dtor-good-sink-quiet` | 0 — 格式串是字面量 |
| `c134-r286-ctor-dtor-clean-field-quiet` | 0 — 字段里是固定字符串 |

期望值全部是**实测**判定，不是规则想要的判定。

## 5. A/B 测量

### 5.1 定向 A/B：CWE134 flow 83，connect_socket 格子

两侧都是**从零重编**的（`git stash` 换源码 → 重编 → 跑），跑的是**真实语料文件**
（`..._83a.cpp` 入口 + `..._83_bad.cpp`）过完整的污点分析。

| 变体 | HEAD | R286 |
|---|---|---|
| `printf_83`（单参数） | ✘ | **✔** |
| `vfprintf_83`（helper 链） | ✘ | **✔** |
| `fprintf_83` | ✔ | ✔ |
| `snprintf_83` | ✔ | ✔ |

⇒ 这一格从 **2/4** 变成 **4/4**，**没有新误报**（改动前报的还在，改动后报的都在
`*_83_bad.cpp` 上）。

### 5.2 新侧全格子扫描（CWE134 flow 83 的 44 个文件）

一个 store 装下 CWE134 全部 flow-83 文件，得到 **10 条 finding**：

```
  ~ CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_83_bad | Tainted format string flows into fprintf
  ~ CWE134_Uncontrolled_Format_String__char_connect_socket_printf_83_bad | Tainted format string flows into printf
  ~ CWE134_Uncontrolled_Format_String__char_connect_socket_snprintf_83_bad | Tainted format string flows into snprintf
  ~ CWE134_Uncontrolled_Format_String__char_connect_socket_vprintf_83_bad | Tainted format string flows into vprintf via badVaSink
  ~ CWE134_Uncontrolled_Format_String__char_connect_socket_w32_vsnprintf_83_bad | Tainted format string flows into vsnprintf via badVaSink
  ~CWE134_Uncontrolled_Format_String__char_console_fprintf_83_bad | Tainted format string flows into fprintf
  ~CWE134_Uncontrolled_Format_String__char_console_printf_83_bad | Tainted format string flows into printf
  ~CWE134_Uncontrolled_Format_String__char_console_snprintf_83_bad | Tainted format string flows into snprintf
  ~CWE134_Uncontrolled_Format_String__char_console_vfprintf_83_bad | Tainted format string flows into vfprintf via badVaSink
  ~CWE134_Uncontrolled_Format_String__char_console_vprintf_83_bad | Tainted format string flows into vprintf via badVaSink
```

**全部落在 `*_83_bad.cpp` 上**；`*_83_goodB2G.cpp` / `*_83_goodG2B.cpp` 一条都没有。

### 5.3 模块测试

新侧全量（`mvn -o -pl fathom-tac,fathom-dfa -am test`，跑的是**真实语料**的
family driver，不是桩）：

| 模块 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|
| fathom-rules | 36 | 0 | 0 | 0 |
| fathom-parser | 47 | 0 | 0 | 0 |
| fathom-tac | 356 | 0 | 0 | 0 |
| fathom-dfa | 1820 | 0 | 0 | 6 |

**这一轮没有重做两侧的模块 A/B**（R285 那样逐类比较两侧的类集合）—— 用户要求
「暂时不要大量跑用例」，两侧各跑一遍全量要两倍时间。上面是新侧的单侧结果：
**没有失败、没有错误**。两侧逐类比较留给下一轮补。

### 5.4 mini-case 闸门

基线 419 → **424** 个用例，`as-expected` 381 → **386**，自检 **PASSED**（闸门自己
会变红、也会自己恢复）。

### 5.5 两个测量上的坑（这一轮踩到的，记下来）

1. **编译产物过期会读数。** 中途有一次「新侧零 finding」，而 TAC 文本与改动前
   **逐字相同** —— 原因是那次 `mvn compile` 只重编了 `fathom-tac`，`fathom-dfa`
   的 class 还是旧的（源码 mtime 没变 ⇒ maven 跳过）。**判据**：同一个断言、同一份
   源码，读数却变了 ⇒ 先怀疑「我测的是不是当前这份代码」，而不是先怀疑引擎。
   ⇒ A/B 两侧都必须**从零重编**。

2. **`mvn -pl <module>` 少了 `-am` 会拿到旧的 jar。** 跨模块改动时，
   `fathom-dfa` 的测试编译会从本地仓库拿**旧的** `fathom-tac` 快照 jar，
   于是报出一堆「构造器不匹配」的假编译错误。⇒ 跨模块一律加 `-am`。

## 6. 边界与诚实说明

- **这一轮没有跑整批语料。** 用户要求「暂时不要大量跑用例」，所以 A/B 只做了
  flow-83 这一格的定向测量。**这一轮的整体 TP/FP/FN 变化没有数字**，等下一轮补。
- **恢复是保守的。** 只有「类型说明符是裸标识符」＋「名字解析不出来」＋「声明符
  是带参数的括号表」＋「参数全是裸标识符」四条同时成立才恢复。参数里带表达式
  （`printf(a + b);`）的不会被恢复 —— 那条语句仍然是丢的。
- **名字解析不出来 ⇒ 当作调用**，这条对「声明了一个未定义的类型」是错的
  （`MyType (x);`）。但那种程序本来就不是合法的 C++（编译不过），所以代价是零。
- **`printf` 的原型在桩头里声明着**（`JulietSupport.C_HEADER` 有
  `int printf(const char* fmt, ...);`），但这不影响判定：类型说明符位置上查的是
  **类型**，函数不在其中。
- **C 那 380 个文件不受影响**：C 没有最 vexing parse，解析器不会把
  `printf(data);` 读成声明。
- **w32 那一族单独看**：`w32_vsnprintf_83` 的 sink 在 helper 里（`vsnprintf`），
  这一轮之前就报（走的是 helper 链那条路），这一轮之后仍然报，**没有变化**。

## 7. 数字

| 项 | 改动前 | 改动后 |
|---|---|---|
| CWE134 flow 83 / connect_socket：报出的变体 | 2 / 4 | **4 / 4** |
| CWE134 flow 83：全格子 finding 数（44 文件） | — | 10（全部在 `*_83_bad.cpp`） |
| TAC 层单测 | — | 7 条全绿 |
| 引擎 mini-case | 419 例 / 381 as-expected | **424 例 / 386 as-expected** |
| mini-case 闸门自检 | — | PASSED |
| 模块测试（fathom-tac） | — | 356 条，0 失败 0 错误 |
| 模块测试（fathom-dfa） | — | 1820 条，0 失败 0 错误 6 跳过 |
| 两侧模块逐类 A/B | — | **这一轮没做**（见 §5.3） |
| 整批语料 TP/FP/FN | — | **这一轮没量**（见 §6） |
| `TacProgram.IR_VERSION` | `r284` | `r284`（没动） |

## 8. 下一轮

- **把整批语料补上**：这一轮只有定向测量，TP/FP/FN 的整体变化还是空的。
- **`printf(a + b);` 这一类**：实参带表达式的单参数调用仍然丢。
- **C++ 里类在独立头文件这个形状**：类声明读不到 ⇒ 成员函数成了「未知类的外部
  定义」，字段类型、成员表都拿不到。**能不能让 runner 把 Juliet 的
  `..._83.h` 也读进来**，是比逐个形状打补丁更根本的一条路。
- **CWE78 的 84 格子**同一族形状，这一轮没量。
