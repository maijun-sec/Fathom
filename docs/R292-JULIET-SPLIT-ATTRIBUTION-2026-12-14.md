# R292 — Juliet runner：让「分片助手」上的 finding 记得上账

> 目标：修掉 R291 留下的那一类缺口 —— **引擎报了，但 runner 记不上账**。
> 这是一轮**只改 runner**（测量工具）的改动：引擎代码一行不动。

---

## 1. 缺口定位（实测，不是推理）

R291 把 CWE-762 的形态判定做对了之后，还剩 **4020 条 FN**。用归属探针
（`tmp/r291/probe/io/github/maijunsec/fathom/dfa/checkers/juliet/R291BucketAttribution.java`）
逐个 bucket 重放归属，这 4020 条分成两类：

| 类别 | FN 条数 | 证据 |
|---|---|---|
| **runner 归属缺口**（引擎报了，记不上账） | 888 | flow 52/53/54 的 bucket 产出 1 条 finding，落在 `badSink_c` |
| **引擎缺口**（引擎根本没报） | 约 2980 | flow 42/43/44/45、61a–74b、81a–84a 的 bucket **一条 finding 都没有** |

### 1.1 flow 52 的形状

Juliet 的 flow 52 是「三个源文件接力传参」：

```
_52a.cpp:  void bad()          { char * data = new char;  badSink_b(data); }
_52b.cpp:  void badSink_b(...) { badSink_c(data); }
_52c.cpp:  void badSink_c(...) { delete [] data; }      // 错配在这里
```

引擎**正确地**报了 finding（`delete[] called on non-array new allocation`），
而且 good 侧（`goodG2B` = `new[]` + `delete[]`、`goodB2G` = `new` + `delete`）
**完全沉默** —— 判定是对的。

### 1.2 为什么记不上账

runner 的归属是**按函数名**做的：bucket 的 canonical bad 是 `bad`，
`AbstractJulietTestRunner.expandFamilyNames` 把它展开成一组名字，
finding 落在哪个展开出来的名字上就算这个 bucket 的。

展开集合是 `bad` / `badSink` / `badVaSink` / `badListSink` / `badSource` /
`badHelper` / `badFunction` / `badGlobal` —— **一组不带分片后缀的名字**。

Juliet 的分片助手续名是 `badSink_b` / `badSink_c` / `badSink_d` /
`badSink_e`，落在展开集合之外。于是：引擎报了 → finding 落在 `badSink_c`
→ 名字对不上 → 整个 bucket 计成 FN。

**这不是引擎的错，也不是 Juliet 的错，是 runner 的名字表少了一维。**

### 1.3 为什么不能直接灌「文件里声明过的短名」

R453 试过把 bucket 里文件实际声明的短名灌进 `FamilyFile.shortNames`
（`AbstractJulietTestRunner` 里那行被注释掉的 `shortNames.addAll(shortFns)`），
结果 CWE-78 / 190 / 191 回归，于是被关掉。

本轮换一条路：**不读文件，改展开规则**。展开本来就是「生成一组可能的名字」
（CWE 前缀那支已经在生成 stem × alpha × kind × suffix 的叉乘了），
把分片后缀加进同一支叉乘，形状一致、可预测，而且不碰任何解析路径。

---

## 2. 改动

**`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`**

1. 新增 `SPLIT_MARKERS = {"_b", "_c", "_d", "_e"}`。

   这四个是**量出来的**，不是猜的：语料里带分片后缀的短名助手共
   **15030 处 / 4272 个文件**（全部在 `.cpp` 里，`.c` 语料一个都没有 ——
   C 风格用的是带 CWE 前缀的拼法），而**没有任何一个**短名助手带 `_a`
   后缀（`_a` 那一份放的是入口点自己）。

2. `expandFamilyNames` 里「裸入口点展开成助手形态」那一支，加上分片后缀：

```java
if (ENTRY_POINT_NAME.matcher(name).matches()) {
    for (String suffix : HELPER_SUFFIXES) {
        out.add(name + suffix);
        for (String marker : SPLIT_MARKERS) {
            out.add(name + suffix + marker);
        }
    }
}
```

**引擎一行没动。** IR 版本也没动（`IR_VERSION` 仍是 `r291`）。

---

## 3. 测量

### 3.1 归属探针（两侧对照）

`tmp/r292/probe/io/github/maijunsec/fathom/dfa/checkers/juliet/R292RunnerAttribution.java`
按 runner 的**原步骤**重放归属：同样的 bucket 分组、同样的短名采集、
同样的 `canonicalEntryNames`、同样的 `expandFamilyNames`，然后问
「引擎的 finding 在不在展开集合里」。

在 Juliet CWE-762 的 flow 52 / 53 / 54 上：

| | buckets scored | verdict BAD | verdict GOOD | 没有归属 |
|---|---|---|---|---|
| **旧侧**（HEAD 的 runner） | 222 | **0** | 0 | **222** |
| **新侧**（本轮的 runner） | 222 | **222** | 0 | **0** |

旧侧那 222 条 finding 落在 `badSink_c`（74）、`badSink_d`（74）、
`badSink_e`（74）三个名字上，**一个都没被认领**。
新侧 222 个 bucket 全部归属到 bad，**没有一个翻成 good** ——
也就是说这一轮没有把 good 侧变成误报。

### 3.2 单测

新增 `R292SplitMarkerAttributionTest`（7 条），钉住四件事：

* 分片后缀进得了展开集合；
* `_a` 不进（`_a` 是入口点自己的文件，没有短名助手带这个标记）；
* bad / good 两支不串；
* **good 侧的分片助手上的 finding 必须计成误报，不能被丢掉**。

R283 的那条归属闸门（`R283BareKindAttributionTest`）一起跑，10 条全绿。

### 3.3 语料 A/B

隔离 classpath，两侧共用同一份快照（引擎类逐字节相同），**只有**
`AbstractJulietTestRunner` 不同：

```
differs: fathom-dfa\test-classes\org\fathom\dfa\checkers\juliet\AbstractJulietTestRunner.class
differs: fathom-dfa\test-classes\org\fathom\dfa\checkers\juliet\AbstractJulietTestRunner$1FamilyFile.class
differs: fathom-dfa\test-classes\org\fathom\dfa\checkers\juliet\AbstractJulietTestRunner$EntryNames.class
```

21 个 driver × 两侧，每 driver 一个 JVM，3 并行 —— 与 R291 同一组 driver，
因为 runner 改动**会**动到不跑被改检查器的家族。

（见第 4 节的表。）

---

## 4. 结果

隔离 classpath，21 个 driver × 两侧，两侧家族集合**完全一致**（18 个 slug），
可以合并总数。

| slug | TP 旧 → 新 | FP 旧 → 新 | FN 旧 → 新 | TN 旧 → 新 |
|---|---|---|---|---|
| **CWE762_Mismatched_Memory_Management_Routines** | **2072 → 2960** | 0 → 0 | **4020 → 3132** | 6092 → 6092 || **CWE590_Free_Memory_Not_on_Heap** | **1320 → 1656** | 0 → 0 | **2901 → 2565** | 4221 → 4221 |
| **CWE122_Heap_Based_Buffer_Overflow** | **381 → 429** | **152 → 200** | **555 → 507** | 784 → 736 |
| CWE121_Stack_Based_Buffer_Overflow | 2670 → 2670 | 1305 → 1305 | 5201 → 5201 | 6566 → 6566 |
| CWE126_Buffer_Overread | 577 → 577 | 395 → 395 | 1715 → 1715 | 1897 → 1897 |
| CWE127_Buffer_Underread | 129 → 129 | 335 → 335 | 829 → 829 | 623 → 623 |
| CWE134_Uncontrolled_Format_String | 4794 → 4794 | 0 → 0 | 126 → 126 | 4920 → 4920 |
| CWE190_Integer_Overflow | 5814 → 5814 | 2934 → 2934 | 630 → 630 | 3510 → 3510 |
| CWE191_Integer_Underflow | 4368 → 4368 | 1464 → 1464 | 354 → 354 | 3258 → 3258 |
| CWE23_Relative_Path_Traversal | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE36_Absolute_Path_Traversal | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE401_Memory_Leak | 2334 → 2334 | 766 → 766 | 370 → 370 | 1938 → 1938 |
| CWE404_Improper_Resource_Shutdown | 498 → 498 | 140 → 140 | 126 → 126 | 484 → 484 |
| CWE416_Use_After_Free | 126 → 126 | 0 → 0 | 394 → 394 | 520 → 520 |
| CWE457_Use_of_Uninitialized_Variable | 540 → 540 | 251 → 251 | 539 → 539 | 828 → 828 |
| CWE761_Free_Pointer_Not_at_Start_of_Buffer | 312 → 312 | 0 → 0 | 624 → 624 | 936 → 936 |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | 212 → 212 | 185 → 185 | 22 → 22 | 49 → 49 |
| CWE78_OS_Command_Injection | 6980 → 6980 | 0 → 0 | 820 → 820 | 7800 → 7800 |
| **合计** | **40487 → 41759 (+1272)** | **7927 → 7975 (+48)** | **19666 → 18394 (−1272)** | **52226 → 52178 (−48)** |

### 4.1 CWE-762 动了哪些格子

**flow 52a–54e 共 12 个 flow（52a/52b/52c、53a/53b/53c/53d、54a/54b/54c/54d/54e）**
的 FN 从每个 74 条降到 **0**，合计 **888 条** —— 与家族层面的 FN 减少量
（4020 → 3132 = −888）**逐位对上**。其余 36 个 flow **一条没动**：

```
flow       FN old   FN new    delta
52a            74        0      -74   <== fixed
52b            74        0      -74   <== fixed
52c            74        0      -74   <== fixed
53a            74        0      -74   <== fixed
53b            74        0      -74   <== fixed
53c            74        0      -74   <== fixed
53d            74        0      -74   <== fixed
54a            74        0      -74   <== fixed
54b            74        0      -74   <== fixed
54c            74        0      -74   <== fixed
54d            74        0      -74   <== fixed
54e            74        0      -74   <== fixed
total         4020     3132     -888
```

（flow 42/43/44/45、61a–74b、81–84、81a–84a、01 的 FN 一条未动。）

### 4.2 harness 等价性

这一轮改的是 runner，所以旧侧必须读出和上一轮**同一个东西**。R292 的旧侧
装的是 R291 的引擎 + R292 之前的 runner，和 R291 新侧装的类**完全一样** ——
逐位相同：

```
driver                       slug                       R291 新侧 vs R292 旧侧
JulietTestRunnerCwe121       CWE121_...                 TP=2670 FP=1305 FN=5201   identical
JulietTestRunnerCwe122       CWE122_...                 TP=2939 FP=1606 FN=6691   identical
JulietTestRunnerCwe122S01    CWE122_...                 TP=452  FP=395  FN=466    identical
JulietTestRunnerCwe122S05    CWE122_...                 TP=381  FP=152  FN=555    identical
JulietTestRunnerCwe126       CWE126_...                 TP=577  FP=395  FN=1715   identical
JulietTestRunnerCwe127       CWE127_...                 TP=475  FP=699  FN=2837   identical
JulietTestRunnerCwe127S01    CWE127_...                 TP=129  FP=335  FN=829    identical
JulietTestRunnerCwe134       CWE134_...                 TP=4794 FP=0    FN=126    identical
JulietTestRunnerCwe190       CWE190_...                 TP=5814 FP=2934 FN=630    identical
JulietTestRunnerCwe191       CWE191_...                 TP=4368 FP=1464 FN=354    identical
JulietTestRunnerCwe23        CWE23_...                  TP=3680 FP=0    FN=220    identical
JulietTestRunnerCwe36        CWE36_...                  TP=3680 FP=0    FN=220    identical
JulietTestRunnerCwe401       CWE401_...                 TP=2334 FP=766  FN=370    identical
JulietTestRunnerCwe404       CWE404_...                 TP=498  FP=140  FN=126    identical
JulietTestRunnerCwe416       CWE416_...                 TP=126  FP=0    FN=394    identical
JulietTestRunnerCwe457       CWE457_...                 TP=540  FP=251  FN=539    identical
JulietTestRunnerCwe590       CWE590_...                 TP=1320 FP=0    FN=2901   identical
JulietTestRunnerCwe761       CWE761_...                 TP=312  FP=0    FN=624    identical
JulietTestRunnerCwe762       CWE762_...                 TP=2072 FP=0    FN=4020   identical
JulietTestRunnerCwe773       CWE773_...                 TP=212  FP=185  FN=22     identical
JulietTestRunnerCwe78        CWE78_...                  TP=6980 FP=0    FN=820    identical

R292 旧侧逐位复现 R291 新侧：True
```

### 4.3 CWE-122 动的 48 条：不是归属错配，是引擎的真误报被看见了

CWE-122 跑的是 OOB checker，**不跑** `FreeNonHeapChecker`，但 runner 的名字
展开对它也生效 —— 所以它跟着动了。两侧的差异逐条列出来：

* **新的 48 条误报**：finding 落在 `goodG2BSink_c` / `goodG2BSink_d` /
  `goodG2BSink_e` 上，消息是 `ArrayAccess reached ArrayIndex`。
* **新的 48 条真阳性**：同一批文件（`cpp_src_char_cat_52a/52b/52c`、
  `53a`..`53d`、`54a`..`54e`）里，finding 落在 `badSink_c` / `badSink_d` /
  `badSink_e` 上。

看源码就知道这是**同一个函数的两个副本**：

```cpp
void badSink_c(char * data)  { char dest[50] = ""; strcat(dest, data); ... }
void goodG2BSink_c(char * data){ char dest[50] = ""; strcat(dest, data); ... }
```

Juliet 把这两个副本区分为 good / bad，靠的是**数据有没有界**（good 侧的源
产生一个短字符串），而不是代码形状。OOB checker 证明不了这个界，所以在
两边都会报。

也就是说：**引擎一直在报，只是之前两边都记不上账**，整格算成 FN。归属修好
之后，它诚实地记成 1 TP + 1 FP。

这是**引擎侧的一个精度缺口被暴露出来**，不是这一轮引入的缺陷，也不是归属
错配（名字里就写着 `good`，归属不会错）。把它藏起来只会让 CWE-122 的
precision 虚高。

### 4.4 净效果

| | 旧 | 新 | 差 |
|---|---|---|---|
| TP | 40487 | 41759 | **+1272** |
| FP | 7927 | 7975 | +48 |
| FN | 19666 | 18394 | **−1272** |
| TN | 52226 | 52178 | −48 |

**+1272 条真阳性换来 +48 条误报**（约 26 : 1）。那 48 条误报是 good 侧的
真误报，记账正确。

---

## 5. 边界：这一轮没有做什么

* **引擎缺口没动**：flow 42/43/44/45（返回值 / 引用 / 函数指针 / 全局变量）、
  61a–74b（容器 / 指针到数据 / 结构体）、81a–84a（虚方法）这些形状引擎
  仍然一条都不报 —— 那是引擎侧的事，不是 runner 的事。
* **flow 81 的虚方法没解决**：finding 落在 `action` 上，这个名字既不是
  `bad*` 也不是 `good*`，展开集合里没有它，也不该有 —— 一个不带判定词的
  方法名没法按名字归属。
* **只动了名字展开**：这一轮没有碰解析、扫描、checker 任何一行。
  runner 改动只影响「finding 记到哪个名字上」，不影响「引擎报了什么」。

---

## 6. 经验

1. **「引擎没报」和「报了但没记上」是两件事** —— R291 结束时那 4020 条
   FN 看着像一大片引擎缺口，探针一重放才发现其中 888 条引擎早就报对了。
   先分清这两类，再决定动哪一层。
2. **测量的工具自己也是被测对象** —— runner 决定「一条 finding 算不算数」，
   它的口径变了，全语料的读数就跟着变。所以 runner 改动**必须单独一轮、
   单独两侧**，不能和引擎改动捆在一起。
3. **生成式展开比读取式收集更可控** —— R453 那条「把文件里声明过的名字
   灌进去」的路被 4272 个文件宽度上的意外同名打中；把规则补进既有的
   叉乘（stem × alpha × kind × suffix）里，形状一致，副作用面可以推理。
4. **标记集合要量，不要猜** —— 「分片后缀是 `_b`..`_e`」是扫出来的
   （`_a` 一个都没有，`.c` 语料一个都没有），不是从命名习惯推出来的。
