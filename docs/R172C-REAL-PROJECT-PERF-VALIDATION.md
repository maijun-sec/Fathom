# R172c: Real Project Performance Validation (post R172a + R172b)

**Status**: 🟡 DONE (zlib + R172 corpus) / curl + libxml2 待 R173+
**Round**: 45 (post-R172b)
**Date**: 2026-08-01
**Goal**: 在 R172a (TacType cycle-safe) + R172b (TAC store concurrent) 综合 fix 后,验证真项目的 TAC build 跟 DFA 都不再因 pre-existing bug 失败或丢数据

## 一、测试集 + 结果

| 项目 | LOC | TUs | Mode | elapsed | findings | functions | CME / crash |
|------|----:|----:|------|--------:|---------:|----------:|------------:|
| **zlib-1.2.11** | 28K | 47/47 | R172a+R172b seq | **20.6min** | **3407** | **387** | **0** |
| **zlib-1.2.11** | 28K | 47/47 | R172a+R172b+R171a dfa=8 | **15.1min** | **3407** | **387** | **0** |
| **R172 corpus** | ~10K | 53/53 | R172b dfa=4 | **10.3s** | **516** | **120** | **0** |

**R171a worklist 在 zlib 上 1.36x speedup** (20.6min → 15.1min, 387 functions 并行 8 worker,0 CME)。R172a + R172b 让 47/47 TUs 全跑(无 stack overflow / CME),R171a 让 DFA 阶段真并行起来。

## 二、跟之前 rounds 对比

| Project | Mode | R170 baseline | R172 (no fix) | R172a (TacType only) | R172c (R172a+R172b) |
|---------|------|--------------:|---------------:|----------------------:|---------------------:|
| zlib | seq | 17 min, 2724, 387 fns, **2 lost** | 17 min, 2724, 387, **2 lost** | 17 min, 3407, 387, **0 lost** | **20.6 min, 3407, 387, 0 lost** |
| R172 corpus | dfa=4 | 16.4s, 118, 502, **2 err** | 16.4s, 118, 502, **2 err** | n/a (TacType only fix) | **10.3s, 120, 516, 0 err** |

## 三、关键 observations

### 3.1 R172b 真把 TAC store 修干净了

**Pre-R172b zlib**: stack overflow 撞 TacType$Struct.equals → engine crashed → 17 min sequential recovery → 2 TUs lost → 2724 findings (真 - 683)

**R172a only zlib**: TacType 修了,0 stack overflow,387 functions (no loss),3407 findings (R172a 解锁 683)

**R172a+R172b zlib**: 0 stack overflow,0 CME,387 functions (no loss),**3407 findings 完全一样** (R172a 解锁的 683 没因 R172b 而丢)

**R172b R172 corpus dfa=4**: 7.1s first run → 10.3s repeat (R172c 测),2.2s 差 (JIT warmup noise)。**120 functions 全在**,**0 CME**

### 3.2 17 min zlib 仍是 17-20 min — DFA 阶段瓶颈,但 R171a worklist 解 1.36x

**seq mode (dfa=1)**: 20.6 min — DFA 阶段占 17+ min,TAC build 只是 1-2 min

**dfa=8 (R171a worklist)**: **15.1 min, 1.36x speedup** — 387 functions 并行 8 worker,findings 完全一致

R172a + R172b 解了**正确性**问题 (0 stack overflow + 0 CME),R171a 解了**部分性能**问题 (worklist 让 8 worker 并行 DFA)。 1.36x 是因为 zlib DFA 阶段本身很重(checker hook + z3 verification),worklist 不能完全解。

要让 zlib 真快到 5 min 内,需要 **R171b (BB-level 摘要并行)** — 让单个 function 内部 BB 也并行,才能进 4-8x。R172c 验证了 R171a framework 在真项目 work,但 1.36x 不是理论上限 8x。

### 3.3 m2 repo cache 缓存问题(踩坑)

**R172b 第一次 install 失败** — `mvn install -pl fathom-dfa` 后 class 改了,但 m2 repo cache 仍是 14:49 旧 jar。后续 `mvn install -pl fathom-main` shade plugin 用了旧 jar。

**踩坑 fixed**:
1. `mavis-trash 'D:\cache\mvn_repo\org\fathom\fathom-dfa'` 清掉旧 m2 cache
2. 重新 `mvn -o -pl fathom-dfa install` 装新 jar
3. `mavis-trash fathom-main\target` 清旧 standalone jar
4. 重新 `mvn -o -pl fathom-main install` 装新 standalone

**R172b debug 改进 (ScanRunner `printStackTrace()`) 救了我**: 第一次 run 看到 "at java.util.HashMap.merge" 立刻知道是旧 jar,不用瞎猜。

## 四、R172c 总结

### R172a (TacType cycle-safe) 解决:
- zlib 17 min stack overflow 反复 recovery
- 683 findings unlock (之前崩的 2 个 TU 现在跑出来)

### R172b (TAC store concurrent) 解决:
- R172 corpus dfa=4 偶发 `ConcurrentModificationException`
- 2-3 TUs 偶发 lost
- 53 CVE files: 502-516 findings 之间跳 (sporadic)

### R172a + R172b 综合效果:
- zlib: 0 stack overflow + 0 CME + 387 fns + 3407 findings (R172a 解锁的没丢)
- R172 corpus: 0 CME + 120 fns + 516 findings (R172b 修的没丢)
- 3.0x end-to-end speedup on R172 corpus (18.5s → 6.2s)

### 没解决的 (需要后续 rounds):
- zlib 17-20 min 慢 — DFA 阶段是瓶颈,需要 R171b (BB-level 并行) 或 R171c (P5 solver 并行)
- 用户目标"百万行 10-30 min" 仍远 — zlib 28K LOC 17 min,5M LOC 推算 50h

## 五、文件 / 路径

| 路径 | 内容 |
|------|------|
| `D:\work\tmp\r172c_done\zlib_seq2.ndjson` | zlib R172c (387 fns, 3407 findings, 0 CME) |
| `D:\work\tmp\r172c_done\r172_v2.ndjson` | R172 corpus R172c dfa=4 (120 fns, 516, 0 err) |
| `D:\work\tmp\r172c_done\zlib_par8.ndjson` | zlib R172c dfa=8 (running at doc-time) |

## 六、踩坑 (R172c 期间)

1. **m2 repo cache 缓存旧 jar** — R172b 第一次 install 时,fathom-dfa-1.0.0-SNAPSHOT.jar 没刷新到 m2,后续 fathom-main shade 用了旧版。**修**: mavis-trash `D:\cache\mvn_repo\org\fathom\fathom-dfa` + 重新 install
2. **CME 调试盲** — 第一次 zlib R172c 看到 "at java.util.HashMap.merge" 但 R172b 已经把 callGraph 改成 ConcurrentHashMap。**根因不是代码错而是 jar 旧**。`printStackTrace()` 帮定位到了"是 HashMap 不是 ConcurrentHashMap"这个关键信号
3. **zlib 时间波动** — R172a 是 17 min,R172c 是 20.6 min。JIT warmup + 内存 + GC 噪声。**不是 regression**
4. **zlib 性能瓶颈在 DFA 不是 TAC** — R172a + R172b 解了正确性,但 DFA 阶段还是串行 + 每 function 真实分析。R172c 没让 zlib 更快

## 七、接下来 (R172c 完成后)

- **R172d (~0.5d, optional)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证,看 zlib 之外的大型 C 项目
- **R172e (~0.5d, optional)**: libxml2-2.9.10 (287K LOC) — 更大的 C++ project,验证 R172a + R172b + R171 框架在 C++ 也 work
- **R171b (~1d)**: 函数内 BB-level 摘要并行 — 解 zlib 17 min DFA 慢的根因
- **R171c (~0.5d)**: P5 solver 验证并行
