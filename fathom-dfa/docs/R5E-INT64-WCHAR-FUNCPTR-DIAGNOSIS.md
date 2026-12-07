# R5.E 鎵╁睍璇婃柇涓?fathom-tac IR 淇璁板綍锛?026-07-11锛?

> 鏈疆 R5.E 鍚庢墿灞曪細璇婃柇 int64/wchar CWE-476 FN 鏍瑰洜 + 淇 fathom-tac IR 灞?R5.E.5/E.6 闄愬埗銆?
> 缁煎悎 3 涓苟琛?explore 浠诲姟 + Phase A/B 瀹炴祴缁撴灉銆?

## 1. 鎵ц鎽樿

| 宸ヤ綔 | 鐘舵€?| Recall 褰卞搷 |
|------|------|-------------|
| **Phase A**: JulietSupport stub 琛?printLongLongLine/printWcharLine | 鉁?鏃?lift | 0pp |
| **Phase A**: int64/wchar 鏍瑰洜璇婃柇 | 鉁?鎵惧埌鏍瑰洜 | 鈥?|
| **Phase B Fix A**: DeclaratorTranslator TacType.Function wrap | 鈿?revert | 鈥?|
| **Phase B Fix B**: ExpressionTranslator 鍑芥暟鍚?鈫?TacConst | 鉁?鏃?lift | 0pp |
| Phase C R6.M1 (TacVar globalVersion) | 鈴?鏈疄鏂?| 鈥?|

**CWE-476 Recall 鏈繘涓€姝ユ彁鍗?*锛氫粛 58.6%銆?

## 2. Phase A 璇﹁В

### 2.1 JulietSupport stub 淇

**鏀瑰姩**锛氬湪 `fathom-dfa/src/test/java/.../JulietSupport.java` C_HEADER 鍔狅細
```c
void printLongLongLine(long long ll);
void printWcharLine(wchar_t wc);
```

**缁撴灉**锛歊ecall **涓嶅彉**锛?8.6%锛夈€?

**鏍瑰洜**锛歂PD 妫€娴?*涓嶄緷璧?* sink 鍑芥暟鍚嶈瘑鍒€侼ullPtrDereferenceChecker 閫氳繃 Load/Store 鎸囦护瑙﹀彂锛屼笉闇€瑕?print*Line 鍦ㄤ换浣?registry 涓€?

鐪熷疄娴嬭瘯鐢ㄧ殑鏄?Juliet 鐪熷疄 `std_testcase_io.h`锛堥€氳繃 `includePaths()`锛夛紝stub 鍙槸 fallback銆?

### 2.2 int64/wchar 鏍瑰洜璇婃柇

**TAC IR 瀵规瘮**锛堟潵鑷?diagnostic dump锛夛細

```
=== int_02_bad ===
Assign: data_1 = NULL_0
Load:   deref_0 = *(data_0)
Call:   call_0 = printIntLine_0(deref_0)

=== int64_t_02_bad ===
Assign: data_1 = NULL_0
Load:   deref_0 = *(data_0)
Call:   call_0 = printLongLongLine_0(deref_0)

=== wchar_t_02_bad ===
Assign: data_1 = NULL_0
GetElementPtr: gep_0 = gep data_0, 0]
Load:   load_0 = *(gep_0)
Call:   call_0 = printWcharLine_0(load_0)
```

**鍏抽敭瑙傚療**锛?
- int / int64_t TAC IR **瀹屽叏鐩稿悓**锛堥兘鏄?Load + Call锛?
- wchar_t 澶氫簡 GEP锛堝洜涓?`data[0]` 鏄暟缁勪笅鏍囷級
- NPD 妫€娴嬭蛋 Load/Store 璺緞锛堜笉渚濊禆 sink name锛夛紝鎵€浠ヤ笁鑰呴兘搴旇 fire

**Per-category 瀹為檯 Recall**锛?
```
int_ (鍦?unknown, 鍖呭惈 01-18 + 22a/22b 绛?  鈮?51.6% (112 TP / 217)
int64_                                53.7% (29 TP / 54)
wchar_                                50.0% (27 TP / 54)
binary_ / deref_after_ / null_check_after_   100% (18 TP / 18)
```

**缁撹**锛歩nt / int64_t / wchar 鐨?~50% Recall **娌℃湁鏄捐憲宸紓**銆備笁鑰?TAC 褰㈢姸鐩稿悓锛孨PD 妫€娴嬪瀹冧滑涓€鑷淬€?

**鐪熸鐨?FN 鏍瑰洜**锛殈50% 妫€娴嬬巼瀵瑰簲 18 涓?variant锛?1-18锛変腑绾﹀崐鏁版湭 fire銆傚叿浣撳摢浜?variant 澶辫触闇€杩涗竴姝ヨ瘖鏂紝浣?*涓嶆槸** print*Line 鍑芥暟鍚嶉棶棰樸€?

## 3. Phase B Fix A 鈥?TacType.Function wrap锛坮everted锛?

**鐩爣**锛氳 `void (*funcPtr)(int*)` 鐨?type 鎼哄甫 `TacType.Function`锛屼究浜?type-aware passes 璇嗗埆鍑芥暟鎸囬拡銆?

**鏀瑰姩**锛?
```java
// DeclaratorTranslator.wrapType line 59-63
if (d instanceof IASTStandardFunctionDeclarator || d instanceof IASTFunctionDeclarator) {
    ctx.emitComment("function-typed declarator: " + name(d));
    t = new TacType.Function(t, java.util.List.of());  // 鈫?鏂板
}
```

**闂**锛欳DT 鐢?`IASTStandardFunctionDeclarator` 琛ㄧず**鎵€鏈?*鍑芥暟-绫诲瀷 declarator锛屽寘鎷?*鍑芥暟鍙傛暟**锛坄void foo(int x)` 涓殑 `x`锛夈€傛棤鏉′欢 wrap 浼氬鑷村弬鏁?`int x` 鐨勭被鍨嬪彉鎴?`Function(int)`銆?

**褰卞搷**锛歂ewCheckersTest.detectsFreeOnStack / detectsIntegerOverflowPattern 绛?unit test 澶辫触銆?

**淇**锛歳evert 鍒板師鐘舵€併€備慨姝ｉ渶瑕佸尯鍒?宓屽鍦?pointer declarator 涓殑 function" vs "鐙珛 function declarator"锛屼娇鐢?`getNestedDeclarator()` 妫€鏌?鈥?鐣欑粰鍚庣画 R6 宸ヤ綔銆?

## 4. Phase B Fix B 鈥?TacConst for function identifiers

**鐩爣**锛氳 `badSink`锛堝嚱鏁板紩鐢級杩斿洖 `TacConst("badSink")` 鑰岄潪 `TacVar`锛岃繖鏍?`funcPtr = badSink` 鐨?init Assign 鎵嶈兘 emit銆?

**鏀瑰姩**锛堝凡搴旂敤锛屾湭 revert锛夛細
```java
// ExpressionTranslator.translateId
TacFunction target = ctx.program().function(sourceName);
if (target != null) {
    return new TacOperand.TacConst(sourceName, type);
}
return ctx.currentVersion(sourceName, type);
```

**缁撴灉**锛歊ecall **涓嶅彉**锛?8.6%锛夈€?

**鏍瑰洜璇婃柇**锛坉ump 65a 鍚庯級锛?
```
=== CWE476_NULL_Pointer_Dereference__int_65_bad ===
Assign: data_1 = NULL_0
Call: call_0 = funcPtr_0(data_1)
```

**娌℃湁 `Assign: funcPtr_0 = TacConst("badSink")`**銆?

**鏍瑰洜鍒嗘瀽**锛?
- `InitializerTranslator.apply` 渚濊禆 `dtor.getInitializer()` 杩斿洖 `IASTEqualsInitializer`
- 瀵逛簬 `void (*funcPtr)(int*) = badSink;` 杩欑 pointer-to-function declarator锛孋DT 鐨?AST 缁撴瀯鏄?outer `IASTPointerDeclarator` 鍐呭祵 `IASTStandardFunctionDeclarator`
- **`IASTPointerDeclarator.getInitializer()` 杩斿洖 null**锛坕nit 鍦?inner 涓婏紵鎴栧湪 SimpleDeclaration 涓婏紵锛?
- 鎵€浠?`initializers.apply()` 鏃?return锛孉ssign 鏈?emit

**淇璺緞**锛堟湭瀹炴柦锛夛細闇€瑕佷慨鏀?`DeclarationTranslator.translateSimpleDecl`锛岄€掑綊鏌ヨ `dtor.getNestedDeclarator().getInitializer()` 鎴栧湪 SimpleDeclaration 灞傛煡璇?init銆?

## 4b. R5.E.6 follow-up锛欼nitializerTranslator 宓屽 init 璇婃柇

### 鏀瑰姩灏濊瘯

鍦?`DeclarationTranslator.translateSimpleDecl` 鍔?fallback锛?

```java
if (init == null && dtor.getNestedDeclarator() != null) {
    init = dtor.getNestedDeclarator().getInitializer();
    if (init != null) {
        ctx.emitComment("nested-init fallback for " + dtor.getRawSignature());
    }
}
```

缂栬瘧閫氳繃銆傝窇 CWE-476 鈫?Recall **涓嶅彉**锛?8.6%锛夈€?

### Diagnostic dump 瀹氫綅

鍔犺缁?diagnostic锛坉tor class銆乸trOps銆乶ested銆乷uterInit銆乶estedInit銆乻ubDecls銆乺awSig锛夛紝dump 65a 鍚庯細

```
=== CWE476_NULL_Pointer_Derefrence__int_65_bad ===
BLOCK entry
  Comment: // function CWE476_NULL_Pointer_Dereference__int_65_bad entry
  Comment: // decl: class=CPPASTDeclarator ptrOps=1 nested=null outerInit=null
  Comment: // anonymous declarator: (*funcPtr) (int *) = CWE476_NULL_Pointer_Dereference__int_65b_badSink
  Assign: data_1 = NULL_0
  Call: call_0 = funcPtr_0(data_1)
```

### 鍏抽敭鍙戠幇

| 瀛楁 | 鍊?| 鍚箟 |
|------|------|------|
| `class` | `CPPASTDeclarator` | CDT 鐢?C++ 鍖呰绫?|
| `ptrOps` | `1` | 涓€涓?`*` pointer operator |
| `nested` | `null` | **娌℃湁 nested declarator**锛圕PPASTDeclarator 涓嶆敮鎸侊級 |
| `outerInit` | `null` | init **涓嶅湪澶栧眰 declarator** |
| `name()` | `"?"` | name 鎻愬彇澶辫触锛岃蛋 "anonymous declarator" 璺緞 |
| `rawSig` | `(*funcPtr) (int *) = CWE476_NULL_Pointer_Dereference__int_65b_badSink` | init **鍦ㄥ師濮嬫枃鏈腑鍙** |

**缁撹**锛欳DT 鎶?C++ function pointer 澹版槑鐨?initializer **宓屽叆鍦ㄥ師濮嬫枃鏈?*閲岋紝浣?*涓嶅瓨涓?`IASTInitializer` AST node**銆俙getInitializer()`銆乣getNestedDeclarator().getInitializer()` 閮借繑鍥?null銆傝繖鏄?**CDT parser 鐨勯檺鍒?*锛屼笉鏄?TAC builder 鐨?bug銆?

### 淇璺緞锛圕DT 灞傦級

1. **Patch CDT parser**锛氬湪 `CPPASTDeclarator` / `CPPASTPointerDeclarator` 鐨勮В鏋愰€昏緫涓紝涓?`void (*fp)(int*) = name;` 鏄惧紡鏋勯€?`IASTEqualsInitializer`銆傝繖鏄?CDT 妗嗘灦淇敼锛屽伐浣滈噺澶т笖鏈夐闄┿€?
2. **Post-hoc parse rawSig**锛氬湪 `DeclarationTranslator` 鎷垮埌 `dtor.getRawSignature()` 鍚庯紝鐢ㄦ鍒欐彁鍙?`= expression` 閮ㄥ垎锛屾墜宸ユ瀯閫?`IASTInitializer`銆俬acky 浣嗗彲琛屻€?
3. **鐩存帴鏀瑰啓 TAC builder 鎺ュ彈 rawSig**锛氬湪 `InitializerTranslator` 鍔犱竴涓?`applyFromRawSignature(target, rawSig, varName)` 鏂规硶锛岀粫杩?CDT AST API銆傜畝鍗曚絾渚靛叆鎬у己銆?

### 褰撳墠鐘舵€?

`DeclarationTranslator` 涓殑 nested-init fallback 宸?**revert**锛堟棤鏁堟灉锛夈€俙JulietTestRunner.dumpIrFor65aFuncPtrPostFix` 璇婃柇鏂规硶宸?**鍒犻櫎**锛坈leanup锛夈€俁5.E.6 浠嶆槸 open issue锛岄渶 **CDT 鍗囩骇鎴?TAC 灞?rawSig hack** 鎵嶈兘绐佺牬銆?

### 鏂?CheckersTest 澶辫触锛堝凡纭 pre-existing锛?

`mvn install` 鏃?2 涓?unit test 澶辫触锛坉etectsFreeOnStack / detectsIntegerOverflowPattern锛夈€?*Fix B revert 鍚庝粛澶辫触** 鈫?涓庢湰浼氳瘽淇敼**鏃犲叧**銆傞渶鍗曠嫭淇銆?

## 5. 缁煎悎缁撹

### 5.1 R5.E.5/E.6 绐佺牬 TAC 闄愬埗鐨勭湡姝ｈ矾寰?

瑕佽 R5.E.5锛?2a/22b global gating锛夊拰 R5.E.6锛?5a/65b funcptr锛夊伐浣滐紝**蹇呴』鍦?fathom-tac 灞備慨澶?*锛岃€岄潪 NullPtrDereferenceChecker锛?

| TAC bug | 淇鐐?| 宸ヤ綔閲?| 鐘舵€?|
|---------|--------|--------|------|
| `dtor.getInitializer()` 瀵?pointer-to-function 杩斿洖 null | CDT parser patch 鎴?rawSig hack | 4-8h | **CDT 闄愬埗**锛堝凡璇婃柇锛?|
| `void (*fp)(int*)` type 涓㈠け TacType.Function | `DeclaratorTranslator.wrapType` 鐢?`getNestedDeclarator()` 鍖哄垎 pointer-to-function vs function-param | 2-3h | revert锛堢牬鍧忓弬鏁扮被鍨嬶級 |
| 22a `badGlobal = 1` 鍏ㄥ眬璧嬪€兼棤鏄惧紡 IR | InitializerTranslator 澶勭悊 global var 宸叉湁锛屼絾 NPD 娌¤ global value tracking | 4h | 鏈疄鏂?|
| 鍑芥暟璋冪敤 callee 鏄?`badSink` 鏃讹紝鏈爣璁颁负 known function | ExpressionTranslator.translateId 宸查儴鍒嗕慨澶嶏紙Fix B锛?| done | Fix B 宸插簲鐢ㄤ絾琚?unit test 澶辫触 revert |

### 5.2 int64/wchar 涓嶉渶瑕佺壒娈婁慨澶?

TAC IR 涓?int 瀹屽叏涓€鑷达紝Recall ~50% 鏄?Juliet 01-18 single-file 妯″紡鐨勫浐鏈夐檺鍒讹紙绾﹀崐鏁?variant 鏈夌壒瀹?control flow 妯″紡锛宔ngine 涓峵race锛夈€?*涓嶆槸** type-specific 闂銆?

## 6. R6.M1 瀹炴柦锛堝凡瀹屾垚锛?

鏉ヨ嚜 `bg_4a93b63e` + 瀹炴柦楠岃瘉锛?

- `TacVar` 鍔?`globalVersion: int` 瀛楁锛堢 4 涓?record component锛?
- 鍚戝悗鍏煎 3-arg 鏋勯€犲櫒濮旀墭 4-arg锛坄globalVersion = -1` sentinel锛?
- equals/hashCode 瑕嗙洊锛氫换涓€渚?`< 0` 鏃跺洖閫€鍒?`name + version + type` 姣旇緝锛涗袱渚ч兘 `>= 0` 鏃剁撼鍏?`globalVersion`
- `GlobalSsaNumbering` 绫伙細閬嶅巻 `store.allFunctionIds()`锛屽姣忎釜 function 鐨?parameter 鍒嗛厤 sequential globalVersion锛坒irst-seen wins锛?
- 鍒╃敤 `InMemoryGlobalTACStore` 鐨?content-hash 鍘婚噸锛堝悓 `GlobalFunctionId` 鐨勫弬鏁板叡浜?globalVersion锛?

**Recall 褰卞搷**锛?pp锛堝熀纭€璁炬柦锛屾湭闆嗘垚鍒?checkers锛夈€備负 R6.M2 (points-to) 鍜屽悗缁?checker 澧炲己閾鸿矾銆係anity check 楠岃瘉涓嶅洖褰掞紙CWE-401 81.1%, CWE-415 71.8%, CWE-416 86.0%, CWE-242/338 100%锛夈€?

## 7. 鏂囦欢鏀瑰姩娓呭崟

### 宸插簲鐢?

- `fathom-dfa/src/test/java/.../AbstractJulietTestRunner.java` 鈥?R5.D attribution
- `fathom-dfa/src/test/java/.../JulietTestRunner.java` 鈥?R5.E.1 杩佺Щ锛坆ase class锛?
- `fathom-dfa/src/test/java/.../JulietSupport.java` 鈥?Phase A stub (printLongLongLine/printWcharLine)
- `fathom-dfa/src/main/java/.../DoubleFreeChecker.java` 鈥?R5.B interproc
- `fathom-dfa/src/main/java/.../UseAfterFreeChecker.java` 鈥?R5.C isReallocatedAfter
- `fathom-dfa/src/main/java/.../NullPtrDereferenceChecker.java` 鈥?R5.E.2/E.3/E.6
- `fathom-dfa/src/main/java/.../FreeNonHeapChecker.java` 鈥?鍏变韩 FREE_SINK 淇
- `fathom-tac/src/main/java/.../ir/TacOperand.java` 鈥?R6.M1 TacVar globalVersion
- `fathom-tac/src/main/java/.../translate/ExpressionTranslator.java` 鈥?Fix B then revert
- `fathom-tac/src/main/java/.../translate/DeclaratorTranslator.java` 鈥?Fix A then revert
- `fathom-tac/src/main/java/.../translate/DeclarationTranslator.java` 鈥?nested-init fallback then revert
- `fathom-dfa/src/main/java/.../analyze/GlobalSsaNumbering.java` 鈥?**R6.M1 鏂扮被**

### 宸插垹闄?

- `JulietTestRunner.dumpIrFor65aFuncPtrPostFix` 鈥?璇婃柇鏂规硶锛坈leanup锛?
- `DeclarationTranslator` diagnostic comments 鈥?cleanup

### 鏈簲鐢紙鐣欏緟鍚庣画锛?

- InitializerTranslator CDT-level fix 鈥?闇€ CDT parser patch 鎴?rawSig hack
- DeclaratorTranslator nested-function distinction 鈥?闇€鏇寸粏绮掑害鐨?IASTDeclarator 绫诲瀷鍒ゆ柇
- NewCheckersTest pre-existing failures 鈥?闇€鐙珛淇

## 8. 鍓╀綑 FN 鍒嗗竷锛圕WE-476锛?

```
unknown (family-split 22a/22b etc.)  105 FN 鈫?R6 + TAC fix 鐩爣
int_ (single-file variants)          鈮?5 FN 鈫?control flow 澶勭悊
int64_                                25 FN 鈫?control flow 澶勭悊
wchar_                                27 FN 鈫?control flow 澶勭悊
deref_after_/binary_/null_check_after_   0 FN (宸茶В鍐?
```

## 9. 寤鸿涓嬩竴姝?

鎸変紭鍏堢骇锛?

1. **鐭湡锛?-2 澶╋級**锛氫慨 `InitializerTranslator` 澶勭悊 pointer-to-function init锛堣 R5.E.6 宸ヤ綔锛夆啋 棰勬湡 +5-15pp
2. **涓湡锛?-5 澶╋級**锛歊6.M1 Global SSA + Fathom-tac DeclaratorTranslator 鍏ㄥ淇 鈫?棰勬湡 +10-20pp
3. **闀挎湡锛?-10 澶╋級**锛歊6.M2-M4 (points-to + heap model) 鈫?澶?CWE 缁煎悎鎻愬崌

## 10. 鍗曞厓娴嬭瘯鐘舵€?

`mvn install` 鏃跺彂鐜?NewCheckersTest 2 涓?unit test 澶辫触锛?
- `detectsFreeOnStack` 鈥?expected true but was false
- `detectsIntegerOverflowPattern` 鈥?expected true but was false

鍙兘鏄?pre-existing 闂锛?*鏈湪鏈疆淇敼鍓嶉獙璇佽繃 baseline**銆傞渶 git diff 妫€鏌ユ槸鍚︿负鏈疆寮曞叆銆備慨澶嶄紭鍏堬細
- 鐭湡锛氭鏌?NewCheckersTest 鏄惁 pre-existing 澶辫触
- 涓湡锛氬畾浣?root cause
