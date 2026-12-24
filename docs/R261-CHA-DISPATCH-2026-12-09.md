# R261：分派候选集与类层次分派（CHA）

日期：2026-12-09
范围：`fathom-dfa` 的 call graph 侧 + `fathom-main` 的扫描开关

---

## 1. 为什么先做这一件事

前一轮的三项盘点里，盘点二（引擎能力）列出一个头号阻塞：

> 全局 call graph 的一个调用点只能挂**一个**被调者 ⇒ 装不下候选集 ⇒ CHA / RTA / 指向分析驱动的分派**没有接口可接**。

这不是"还没写"，是**没有位置可写**。`CallSite` 是一条 record，字段是
`caller / callee / callInstruction / kind` —— 候选集在这个形状里无处安放。
于是：

- 类层次分派（CHA）算出来的"可能有 N 个目标"无处存放；
- 可达性驱动分派（RTA）、指向分析驱动分派同理；
- 上下文敏感的调用图（k-CFA）拿到的也只是"一个"被调者。

这一轮补的就是这个位置。补完之后，上面三种分派有了同一个接口：
**先算出一个候选集，再由消费者决定要不要把边放宽。**

---

## 2. 补上的接口

| 新增 / 改动 | 作用 |
|---|---|
| `CallSite.candidates`（新字段） | 一个调用点可以挂多个候选。始终包含 `callee()`；不装解析器时就是它自己 |
| `ClassHierarchyIndex`（新） | 跨 TU 合并的类层次。回答"静态类型是 X 时，哪些类可能是动态类型" |
| `CallTargetResolver`（新接口） | 分派的可插拔点。请求里带调用者、调用指令、IR 给的被调名字、builder 已选中的被调、同名定义清单、类层次 |
| `ChaCallTargetResolver`（新） | 基于类层次的实现。静态类型已知时给出"静态类型的定义 + 它的所有 override" |
| `GlobalCallGraph.candidateCalleesOf`（新） | 一个函数能到达的全部候选（O(1)） |
| `GlobalCallGraphBuilder.withTargetResolver` | 装解析器 |
| `GlobalCallGraphBuilder.withCandidateEdges` | 让**图的边**跟随候选集（遍历因此能到达 override） |
| `ScanConfig.chaDispatch` + `--cha-dispatch` | 生产开关，**默认关** |

### 2.1 默认路径零变化

不装解析器时，`CallSite` 的候选集就是它自己，图的边一个不动。
门禁里有一条 `withoutAResolverEveryCallSiteHasExactlyOneCandidate` 钉住这件事。

### 2.2 解析器可以改被调者

解析器的返回值不只是候选集，还有"这个调用点应该指向谁"。
这是必要的：**builder 的叶子名查找根本看不见 `Class::method`**（第 4.2 节），
成员调用在今天根本解析不到定义，只能落到一个 phantom 节点上。
解析器知道静态类型，就能指到真正的定义。

---

## 3. 命中面（实测）

语料：Juliet v1.3，C/C++ 家族目录。

| 项 | 数量 |
|---|---|
| 源文件总数（`.c` / `.cpp` / `.h`） | 105 727 |
| 其中 `.cpp` | 46 747 |
| 带继承（`class X : public Y`）的文件 | **2 372** |
| 其中 "82" 变体头文件 | **1 185** |
| "81" 变体头文件 | 1 185 |

"82" 变体的注释写得很直白：

> Flow Variant: 82 Data flow: data passed in a parameter to a virtual method called via a pointer

它的形态是：

```cpp
class CWE134_..._82_base { public: virtual void action(wchar_t * data) = 0; };
class CWE134_..._82_bad    : public CWE134_..._82_base { public: void action(wchar_t * data); };
class CWE134_..._82_goodG2B: public CWE134_..._82_base { public: void action(wchar_t * data); };
class CWE134_..._82_goodB2G: public CWE134_..._82_base { public: void action(wchar_t * data); };

CWE134_..._82_base * baseObject = new CWE134_..._82_goodG2B;
baseObject->action(data);
```

⇒ **一个调用，三个可能的目标，静态类型是基类。** 这正是类层次分派要回答的问题，
语料里有 1 185 个这样的文件。

---

## 4. 三个测量到的真缺陷

### 4.1 store 用叶名做函数身份，同名成员互相覆盖

`InMemoryGlobalTACStore.newId` 用 `fn.name()`（叶名）做 id 的 symbol。
同一个文件里两个同名成员（基类与派生类各定义一个 `method`）会拿到**同一个 id**，
`byFunctionId.put` 让后写的覆盖先写的 ⇒ **一个函数被静默丢弃**。

实测证据：R261 门禁最初写三个同体（空函数体）的成员，三个类各一个，
结果 store 里只剩一个 —— 因为 store 还有一层内容哈希去重
（`contentHashToId.computeIfAbsent`），**函数体相同就算同一个函数**，
哪怕它们在不同文件、不同类里。门禁改成给每个类不同的函数体后才暴露出来。

这条不修，CHA 在"同一个文件里定义基类和派生类"的代码上根本无从下手。

### 4.2 builder 的叶子名查找看不见 `Class::method`

`GlobalCallGraphBuilder.resolveToRealFunction` 拿 IR 给的叶名（`method`）
去比 `GlobalFunctionId.symbol()`。而 symbol 是**限定名**（`C::method`）
—— 不相等；代码里那条 `::` 尾名兜底是把**被调名字**剥前缀，
不是把**定义**剥前缀，所以也不匹配。

⇒ 成员调用解析不到定义，落到 `("inline", "method")` 这个 phantom 节点。

### 4.3 叶子名解析会把所有调用点绑到同一个定义

`GlobalFunctionId` 的集合是按 `namespace::symbol` 排序的（`allFunctionIds`
返回 TreeSet）。三个 override 的 symbol 都是 `action`，namespace 是文件路径 ⇒
排序按文件名 ⇒ **`_bad.cpp` 排最前**。

⇒ 今天 `baseObject->action(data)` 无论对象是什么，都解析到 `_bad` 那个实现。
两个 good 变体的调用点因此落到了 bad 的 sink 上。

门禁 `withoutADispatchEveryCallSiteReachesTheFirstDefinition` 把这个现状钉住了：
它不是"将来会变好"，而是**现在就是这样**，所以有据可依。

### 4.4 在真实语料上量出来的两个 TAC 侧阻塞点

上面的 4.1–4.3 是从代码读出来的。为了不把"读出来的推断"当成事实，
拿 Juliet "82" 变体的**真实文件**（头文件 + 三个实现 + 调用方）跑了一遍探针，
用 CDT 后端解析、注册进同一个 store、然后建 call graph。实测结果：

**能拿到的部分：**

| 项 | 实测 |
|---|---|
| 类层次 | `classToParent` 3 条边（base + 三个派生类），`ClassHierarchyIndex{classes=4, edges=3}` |
| 三个 override 的 store 身份 | 三条不同的 id（分属三个文件），叶名都是 `action` |
| 限定名 | 正确：`CWE134_..._82_bad::action` |

**拿不到的部分（两个阻塞点）：**

| 阻塞点 | 实测 |
|---|---|
| (A) 成员调用根本没进 TAC | `baseObject->action(data)` 降成了 `// limited: field action: ordinal unresolved` —— **一条 Call 指令都没有**。整个 call graph 里没有任何被调者叫 `action` 的调用点 |
| (B) 外部定义的成员函数没有 `enclosingClass` | 三个 `action` 定义的 `fn.enclosingClass()` 都是 null（它们的限定名里却写着所属类） |

⇒ (B) 这一轮就修掉了：限定名的前缀就是类名，
**类层次知道这个名字是类**时它就是所属类，命名空间里的自由函数不会混淆
（命名空间前缀不在类层次里）。修完之后，真实语料上的成员索引是：

```
action=[MemberMethod{..._82_bad.cpp::action, enclosingClass=..._82_bad},
        MemberMethod{..._82_goodB2G.cpp::action, enclosingClass=..._82_goodB2G},
        MemberMethod{..._82_goodG2B.cpp::action, enclosingClass=..._82_goodG2B}]
```

⇒ (A) 是剩下的唯一阻塞点，也是最深的一个：
**调用本身不在 IR 里** ⇒ 没有任何分派分析能看到它 ——
候选集、类层次、解析器都还没轮到上场。
这需要 TAC 侧改：把 `obj->m(args)` 降成一条 Call，
被调名是方法名，接收者走 receiver 通道。

---

## 5. 门禁

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/cg/R261ChaDispatchTest.java`，16 项：

- 类层次跨 TU 合并；未知类的后代只有它自己；层次知道哪些名字是类；
- 候选集包含静态类型的定义与它的 override，不包含无关类；
- 候选集始终包含 `callee()`；
- 不装解析器时每个调用点恰好一个候选；
- 候选集变宽时图的边不动；
- 更宽的可达范围与边分开暴露（`calleesOf` vs `candidateCalleesOf`）；
- 打开候选边时遍历能到达 override，不打开时不能；
- 没有接收者的调用不被放宽；
- 静态类型是别的类时只到那个类；
- 限定名里的类在 `enclosingClass` 缺失时能被认出来（第 4.4 节 (B) 的修法）；
- 命名空间里的自由函数不会因为有前缀就被当成成员；
- Juliet "82" 形态的复现：现状绑到 `_bad`、分派后三个 override 都在候选里、
  打开候选边后三个都可达。

回归：用 R261 的新类跑既有测试（`GlobalCallGraphBuilderTest`、
`R87BLibraryCallClassifierTest`、`ContextSensitiveCallGraphTest`、
`ContextSensitiveAnalyzerTest`、`R259WiredRuleTest`、`R260EngineCapabilityTest`、
`JulietTestRunnerCwe481`）—— **54 项全绿，零退化**。

---

## 6. 没测的（这一轮没有证据的部分）

1. **没有在 Juliet 全套上做 A/B。** 原因不是省事，是机制上还没有变化：
   成员调用压根不在 TAC 里（第 4.4 节 (A)），静态类型与调用点都到不了分派侧，
   打开 `--cha-dispatch` 在今天的语料上不会有可观测差异。要有 A/B，
   得先把调用降进 IR（下一轮）。
2. **生产开关默认关。** 打开它会改变分析覆盖到的函数集合，
   在没有 A/B 数字之前不默认打开。
3. **RTA 与指向分析驱动的分派还没有实现**，但接口已经是它们要用的形状：
   装一个 `CallTargetResolver` 实现即可。
4. **候选集目前还没有被消费方真正用起来**：图要开 `withCandidateEdges`
   才会让遍历走到候选。这一轮没有打开，因为第 1 条说的原因 ——
   在成员调用不进 IR 之前，打开它也走不到任何 override。

---

## 7. 下一轮

| 轮次 | 事项 | 理由 |
|---|---|---|
| R262 | 把 `obj->m(args)` 降成一条 Call（被调名是方法名，接收者走 receiver 通道） | 第 4.4 节 (A)：成员调用现在压根不在 IR 里，这是分派分析的唯一阻塞点 |
| R263 | store 的函数身份 | 同名成员不再互相覆盖（第 4.1 节）；内容哈希去重也要区分"同体但不同类" |
| R264 | 1 185 个 "82" 变体上的 A/B | R262 的验收数字：CHA 打开后 FP 应下降（good 变体不再落到 bad 的 sink），TP 不应下降 |
| R265 | RTA / 指向分析驱动的解析器 | 接口已在，实现是下一件事 |
