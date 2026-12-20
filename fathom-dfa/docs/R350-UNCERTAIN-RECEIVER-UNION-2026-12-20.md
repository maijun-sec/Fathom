# R350：接收者的类不唯一时，摘要是**并集**

## 缺口

形状：一个虚方法 `action`，三个派生类：

* `r350_sink::action` → `system(data)`：形参到了 sink；
* `r350_quiet::action` → `r350_helper(data)`：形参到了一个**不是 sink** 的助手；
* `r350_calm::action` → `r350_helper(data)`：同上。

调用方把指针在两个分支里分别指向两个类：

```cpp
const r350_base *object = 0;
if (which) {
  object = new r350_quiet();
} else {
  object = new r350_sink();
}
object->action(buffer);          // buffer 是 socket 读进来的
```

⇒ 接收者的**类不确定**：这一次运行可能是 `r350_quiet`，也可能是 `r350_sink`。
坏的那个覆盖体能把脏数据交给 sink ⇒ 这条调用**必须**报出来。

探针实测（**修复前**）：**两条降级都是 0 条** —— 漏报。

调试副本把这一步拍下来了：

```
DBG   -> classes=[r350_quiet, r350_bad] callee=r350_quiet::action
         byFn=[SinkExposure(param=0, sink=r350_helper, path=param)]
```

⇒ 类集合有**两个**，但查找**遇到第一个有覆盖体的类就返回** ⇒ 安静那个赢了 ⇒
坏侧的摘要（`param 0 → system`）被整个丢掉。

## 改法

`receiverCallee` 改名 `receiverCallees`，返回**所有**能到达的覆盖体；`exposuresFor`
取它们的**并集**。

理由是 may 分析：调用可能到达任一覆盖体，摘要就得覆盖两者。
取其一会把另一支丢掉 —— 而被丢掉的那支可能正是到达 sink 的那支。

## 测量

### 矩阵（`MATRIX_CELLS` 234 → **237**）

新增 3 格：

| 格 | 形状 |
| --- | --- |
| `c78-r350-receiver-class-uncertain` | 产品口径的降级，安静类在前 |
| `c78-r350-receiver-class-uncertain-order` | 同一形状，分支顺序对调（判决不得依赖「分析先看到哪个类」） |
| `c78-r350-receiver-class-uncertain-r88a1` | R88A-1 的降级（同病） |

矩阵 A/B（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 490
SAME 488 / CHANGED 2
  c78-r350-receiver-class-uncertain-report        OLD=0  NEW=1 | maybePath/Taint
  c78-r350-receiver-class-uncertain-r88a1-report  OLD=0  NEW=1 | maybePath/Taint
```

变化的正好是本轮的两个新报告格（**旧侧那里是漏报**）；
「顺序对调」那一格两侧都是 1/0 —— 它钉的就是「判决与顺序无关」。

### 语料抽样（15 文件 / 5 桶，CWE-78 flow 81）

| 口径 | 结果 |
| --- | --- |
| R86（产品口径） | SAME 5 / CHANGED 0 |
| R88A-1（runner 口径） | SAME 5 / CHANGED 0 |

### 家族普查（额外证据）

CWE-78 的 flow 81 + flow 82 全部 200 个桶 / 600 个文件，两个口径各跑一遍：

| 口径 | 桶 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- |
| R86（产品口径） | 200 | **200** | 0 | 0 | 0 | 0 |
| R88A-1（runner 口径） | 200 | **200** | 0 | 0 | 0 | 0 |

> 普查属额外证据（按用户协议不跑全量语料），此处只覆盖 flow 81/82 两个流，不是整族。

语料测不出本轮： Juliet 那两个流里接收者的类**都是确定的**（一个临时对象绑定到引用），
所以「并集」与「取一个」结论相同 —— 这一族只能证**没回退**。

### 模块套件与闸门

模块套件（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

| 模块 | 旧侧 | 新侧 |
| --- | --- | --- |
| `fathom-dfa` | 2488 found / 3 skipped / 2479 successful / **3 failed** | 2488 found / 3 skipped / 2482 successful / **0 failed** |
| `fathom-main` | 105 found / 0 skipped / 105 successful / 0 failed | 105 found / 0 skipped / 105 successful / 0 failed |

旧侧那 3 条红**正好**是本轮的新能力：

* `MatrixRegressionTest.theThirtySeventhEditionCellsAreGreen`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r350-receiver-class-uncertain-report`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r350-receiver-class-uncertain-r88a1-report`

（「顺序对调」那一格在旧侧就是绿的 —— 它钉的是「判决与顺序无关」。）

闸门（`fathom-dfa/scripts/r270_mini_case_gate.py`）：

```
suite: tests=1044 failures=0 errors=0 skipped=0
  cases                    1010   (was 1004)
  as-expected              973   (was 967)
  known-gaps                30
  known-false-positives      7
GATE PASSED
```

+6 条全是 as-expected —— 没有一条 gap 或误报被顺带改掉。

## 遗留

1. **接收者的类完全未知时（接收者来自形参），摘要仍按名字取一个覆盖体** ——
   同样应该是「所有覆盖体的并集」，但那需要一张「名字 → 覆盖体列表」的索引，尚未做。
2. **两个同名覆盖体放在同一个 TU 里会碰撞**：IR 按**叶子名**索引函数，第二个定义覆盖第一个，
   后者根本没进 store。自写用例必须把两个覆盖体**分到各自的 TU**，否则测的是碰撞而不是派发。
3. **调用图仍然按叶子名选覆盖**（R347 起就记着）：`action` 的多个覆盖共用一个名字，
   调用图的边可能指向别的覆盖体。
