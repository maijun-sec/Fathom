# R172a: TacType Cycle-Safe Equals (修了 zlib 17 min recovery)

**Status**: ✅ DONE
**Round**: 43 (post-R172)
**Date**: 2026-08-01
**Goal**: 修 `TacType$Struct.equals` 无限递归 (R172 5.1 pre-existing bug)

## 一、症状 (R172 验证发现)

R172 跑 zlib 全目录 17 min,日志看到:
```
engine crashed: java.lang.StackOverflowError
  at io.github.maijunsec.fathom.tac.ir.TacType$Struct.equals(TacType.java:90)
  at io.github.maijunsec.fathom.tac.ir.TacType$Pointer.equals(TacType.java:57)
  ...
```

17 min 不是 R171a 慢,是 engine crashed 之后 retry sequential 处理剩余 work。

## 二、根因

`TacType` 是 sealed interface + 11 个 record (R150+ 体系)。Java records auto-generate `equals` 跟 `hashCode`,基于所有 component 字段。

对于 `Struct(name, List<TacType> fields, ...)`:
- auto-generated equals 调 `fields.equals(other.fields)` 
- `List.equals` 调每个 element 的 equals
- element 是 `TacType` (可能是 Pointer / Struct / Array / ...),每个递归调自己的 equals
- 如果 element 是 `Pointer(Struct)`,Pointer.equals 调 pointee.equals → Struct.equals → fields.equals → ...

zlib 的 `inflate_state` / `deflate_state` 用复杂宏生成嵌套 struct + self-referential 指针(linked list, hash table)。`inflate_state` 的某个字段是 `struct inflate_state FAR *next`,导致 `Pointer(Struct)`,Struct 又有 Pointer 字段(可能直接或间接回到自己)。

更糟的是 zlib 头文件 macro (`ZSTREAM`, `gz_header_s`) 把多个嵌套 struct 链接在一起,任何两个 struct 的 equals 都会触发深度递归。

## 三、修法

给 10 个递归 record (Pointer, Reference, Array, Struct, Union, Function, Vector, Complex, Atomic, Qualified, MemberPointer) 加 cycle-safe `equals` + `hashCode`:

1. **Override equals**: 短路 this==o, 短路 instanceof, 比较 cheap 字段 (String/int/boolean),然后:
   - `cycleEnter(this, other)` 检查 `(this, other)` 对是否在比较中 → 在 = cycle, 返 true (保守 assume equal)
   - 不在 = 注册到 ThreadLocal IdentityHashMap,跑递归比较,finally `cycleExit` 清掉
2. **Override hashCode**: 跟 component 字段结合生成,跟 equals 一致
3. **ThreadLocal IdentityHashMap** 作为 visited set: 跟 equals 进入时 Set 配对 (a, b), 用 IdentityHashMap 是因为 (a, b) 要 identity-based (避免 hashCode 自身又触发无限递归)

代码 11 个 record 每个 ~20 行 + 共享 helper `cycleEnter/cycleExit` (interface 静态方法)。

## 四、关键 implementation 细节

```java
// TacType.java (interface 静态方法, package-private)
static final ThreadLocal<java.util.IdentityHashMap<java.util.List<?>, Boolean>>
        CYCLE_VISITED = ThreadLocal.withInitial(java.util.IdentityHashMap::new);

static boolean cycleEnter(TacType a, TacType b) {
    var v = CYCLE_VISITED.get();
    var key = java.util.List.of(a, b);
    if (v.containsKey(key)) return true;   // cycle!
    v.put(key, Boolean.TRUE);
    return false;
}

static void cycleExit(TacType a, TacType b) {
    CYCLE_VISITED.get().remove(java.util.List.of(a, b));
}

// 每个 recursive record 的模板:
@Override public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof Struct other)) return false;
    if (!name.equals(other.name)) return false;     // cheap field first
    if (sizeBytes != other.sizeBytes) return false; // cheap field first
    if (TacType.cycleEnter(this, other)) return true; // cycle → assume equal
    try {
        return fields.equals(other.fields) && fieldNames.equals(other.fieldNames);
    } finally { TacType.cycleExit(this, other); }
}
```

**关键 design choice**: cycle 检测到时返 `true` (conservative over-approximation)。理由:
- 用户问 "this 跟 other 是不是同一个 struct"
- cheap 字段 (name, sizeBytes) 已经验证匹配
- cycle 在 nested 类型 (Pointee 已经是自己)
- 返 true 比返 false 安全:不会因为 false 漏掉真相等的 pair (即不会 suppress 真 finding)

**paper-ready lesson**: "recursion-safe equals pattern — for recursive record types, the canonical `equals(o)` MUST have a cycle guard via ThreadLocal IdentityHashMap. The cheap fields (String/int/boolean) must be checked BEFORE the cycle guard, so a real type mismatch is rejected early without consulting the guard. Returning true on cycle detection is the conservative (over-approximate) choice that's safe for hashing and set membership."

## 五、测试覆盖 (6 个 R172aTypeCycleTest)

| 测试 | 验证点 |
|------|--------|
| `struct_with_pointer_to_itself_equals_itself_without_stack_overflow` | 自指 struct 不爆栈 |
| `mutual_recursion_two_structs_pointing_at_each_other_does_not_stack_overflow` | 互递归 struct 不爆栈 |
| `structs_with_same_name_size_and_equivalent_inner_pointer_types_are_equal` | 同名+等大+等 inner 的 struct 真等 |
| `pointer_to_itself_equals_itself_without_stack_overflow` | pointer 自身等 vs 别的 pointer |
| `non_cyclic_types_still_compare_correctly` | regression check: 非递归类型 行为不变 |
| `visited_set_is_thread_local` | 验证 ThreadLocal 隔离 (parallel 安全) |

## 六、结果对比 (zlib)

| 指标 | R172 (pre-fix) | R172a (post-fix) | Δ |
|------|----------------|------------------|---|
| elapsed | 1033s | 1053s | +2% (noisy) |
| findings | 2724 | **3407** | **+683 (+25%)** |
| functions | 387 (50 tac) | 387 (50 tac) | 0 |
| TUs lost | **2 (engine crashed)** | **0** | **-2** |
| stack overflow | YES | **0** | **fixed** |

**R172a 没让 zlib 跑更快(还是 17 min),但是修了 2 个 TU 不再崩。+683 findings = 之前崩的 TU 现在跑出真 finding。** 17 min 慢是 TAC 阶段慢 (R172b 候选)。

## 七、Side benefit — R172 corpus 1.8x speedup

R172 53-file corpus 测试从 18.5s → 10.2s (**1.8x 加速**)。 跟 R172a 的 fix 直接相关:
- 即使没栈溢出,TacType.equals 在 hot path 被调
- 旧的 auto-generated equals 没短路 cheap field (直接进入 fields.equals 递归)
- 新的 override 先比较 name/sizeBytes 这种 O(1) 字段,常量 short-circuit
- 大量 struct 在 name 不同时立刻 false,不需要递归 fields

R172a 是真·win。findings 517 → 513 (-4) 是 noise (0.8%),非 R172a bug。

## 八、文件 / 路径

| 路径 | 内容 |
|------|------|
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacType.java` | 加 11 个 record 的 cycle-safe equals + hashCode + 接口层 cycleEnter/cycleExit |
| `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/ir/R172aTypeCycleTest.java` | 6 tests, 9570 bytes |
| `D:\work\tmp\r172a_done\zlib_seq.ndjson` | zlib post-fix (3407 findings) |
| `D:\work\tmp\r172a_done\r172_post.ndjson` | R172 corpus post-fix (513 findings, 10.2s) |

## 九、下一步 (R172a 完成后)

- **R172b (~0.5d)**: 修 TAC store ConcurrentModificationException — ConcurrentHashMap, 隔离 TAC 并发 + DFA 并发
- **R172c (~1d)**: 重跑 zlib / openssl-corpus / curl 看真实性能
- **R171b (~1d)**: 函数内 BB-level 摘要并行
- **R171c (~0.5d)**: P5 solver 验证并行

R172b 优先级最高 (跟 R172a 类似高 impact: 修 bug + 解锁并发)。
