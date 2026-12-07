# Juliet CWE476 NULL Pointer Dereference 璇勪及鏂囨。

> 鏈枃妗ｆ⒊鐞?Juliet Test Suite v1.3 CWE476 娴嬭瘯闆嗙殑缁撴瀯銆佸懡鍚嶈鍒?
> 浠ュ強褰撳墠 `fathom-dfa` 鍦ㄨ娴嬭瘯闆嗕笂鐨勮瘎浼版祦绋嬩笌鍩虹嚎鎸囨爣銆?
> 闈㈠悜 `NullPtrDereferenceChecker` 鐨勫悗缁紭鍖栧伐浣溿€?

## 1. 鑳屾櫙涓庤矾寰?

`fathom-dfa` 妯″潡鐨?NULL 鎸囬拡瑙ｅ紩鐢ㄦ鏌ュ櫒浠?Juliet Test Suite v1.3 涓?
鐨?CWE476 鐩綍浣滀负涓诲洖褰掗泦銆傛墍鏈夌浉鍏虫簮鐮佸潎鍦?`fathom-dfa` 鍐呴儴,
涓嶉渶瑕佷慨鏀瑰叾浠栧瓙妯″潡銆?

| 鐢ㄩ€?| 璺緞 |
|------|------|
| Juliet 娴嬭瘯闆嗘牴 | `D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master` |
| CWE476 鐢ㄤ緥鐩綍 | `...\C\testcases\CWE476_NULL_Pointer_Dereference` |
| Juliet 澶存枃浠舵敮鎸?| `...\C\testcasesupport` (鍚?`std_testcase.h`) |
| 娴嬭瘯椹卞姩 | `fathom-dfa\src\test\java\org\fathom\dfa\checkers\juliet\JulietTestRunner.java` |
| 妫€鏌ュ櫒瀹炵幇 | `fathom-dfa\src\main\java\org\fathom\dfa\checkers\NullPtrDereferenceChecker.java` |
| 娉ㄥ唽涓績 | `fathom-dfa\src\main\java\org\fathom\dfa\checkers\DefaultCheckerRegistry.java` |
| 褰撳墠璇勪及鏂囨。鐩綍 | `fathom-dfa\docs` |

椹卞姩鍛戒护(浠庝粨搴撴牴鐩綍鎵ц):

```
mvn -pl fathom-dfa -am -DskipTests=false ^
  "-Dtest=JulietTestRunner#runAllJulietCwe476" ^
  "-Dsurefire.failIfNoSpecifiedTests=false" test
```

`JulietTestRunner.runAllJulietCwe476` 璺戝畬浼氬悜 stdout 鎵撳嵃姹囨€汇€?
鍒嗙被璁℃暟銆丗P 鍒楄〃鍜?FN 鍒楄〃銆傛敞鎰忓畠鍙鏌ヨ矾寰勬槸鍚﹀瓨鍦?
鑻?Juliet 鐩綍缂哄け鍒欑敤 `assumeTrue(false, ...)` 璺宠繃璇?JUnit 鐢ㄤ緥,
涓嶄細璁╂瀯寤哄け璐ャ€?

## 2. Juliet CWE476 鐢ㄤ緥鍛藉悕瑙勫垯

CWE476 鐩綍閲岀殑婧愭枃浠剁粺涓€閲囩敤濡備笅妯″紡:

```
CWE476_NULL_Pointer_Dereference__<category>_<variant>.<ext>
```

- `category` 鎻忚堪鏁版嵁绫诲瀷鎴栨眹鐐?sink)妯″紡銆傚綋鍓嶅彲瑙佺殑绫诲埆:
  `char`, `int`, `int64_t`, `long`, `struct`, `wchar_t`(C 鏁版嵁绫诲瀷);
  `class`(C++ 绫?;浠ュ強涓夌姹囩偣妯″紡 `binary_if`, `deref_after_check`,
  `null_check_after_deref`銆?
- `variant` 鏄袱浣嶆垨涓や綅浠ヤ笂鏁板瓧,鏁板瓧鍚庨潰鍙兘杩樻湁瀛楁瘝鍚庣紑 `a/b/c/d/e`,
  琛ㄧず婧愮爜琚媶鍒板涓枃浠朵腑浠ユ瀯閫犺法鏂囦欢娴併€?
- 鎵╁睍鍚? `.c` 鎴?`.cpp`銆俙class` 鍏ㄤ负 `.cpp`;`char_33`銆乣int_33`銆?
  `int64_t_33`銆乣long_33`銆乣struct_33`銆乣wchar_t_33` 鏄?C++ 鐢ㄤ緥,
  鍏朵粬绫诲埆鍩烘湰鏄?C銆?
- 澶存敞閲婇噷鐨?`Sinks:` / `Flow Variant:` 鏍囨槑璇ョ敤渚嬮拡瀵圭殑鍏蜂綋缂洪櫡妯″紡
  涓庢祦鍙樹綋,鍙笌鍙樹綋缂栧彿浜ゅ弶瀵圭収銆?

## 3. 鍙樹綋缂栧彿鑼冨洿涓庡惈涔?

鍙樹綋缂栧彿鏄?Juliet 鐢ㄦ潵鍖哄垎鎺у埗娴?/ 鏁版嵁娴佸舰鎬佺殑鏍稿績缁村害銆?
CWE476 瑕嗙洊浠ヤ笅缂栧彿娈?

| 缂栧彿娈?| 鍚箟 |
|--------|------|
| `01`-`18` | 鍩虹嚎娴佸彉浣撱€傛簮浠ｇ爜涓庢眹鐐归兘鍦ㄥ悓涓€涓嚱鏁颁綋鍐?宸紓涓昏鍦ㄦ眹鐐规ā寮忔垨鍙橀噺鏉ユ簮鏂瑰紡銆?|
| `21`    | 鎸囬拡鍦ㄥ嚱鏁伴棿浼犻€掑苟鏈€缁堣瑙ｅ紩鐢?婧愬嚱鏁版妸 `NULL` 浣滀负杩斿洖鍊间紶鍑恒€?|
| `22`    | 婧愪笌姹囩偣鎷嗗埌涓嶅悓鏂囦欢,閫氬父鎷嗘垚 `22a.c`(婧?鍒嗗彂) 涓?`22b.c`(姹囩偣)銆?|
| `31`    | `const` 闄愬畾绗︽暟鎹€?|
| `32`    | `volatile` 闄愬畾绗︽暟鎹€?|
| `33`    | C++ 绫荤被鍨?甯︽瀯閫?鏋愭瀯璺緞(`.cpp`)銆?|
| `34`    | 鎸囬拡鏁扮粍 / 鏁扮粍褰㈠紡鐨勯棿鎺ヨВ寮曠敤銆?|
| `41`    | 缁撴瀯浣撴垚鍛橀€氳繃鍑芥暟鎸囬拡浣跨敤銆?|
| `44`-`45` | 涓?41 鐩歌繎鐨勭粨鏋勪綋 / 鎺у埗娴佸彉浣?鍏蜂綋璇箟浠ョ敤渚嬪ご娉ㄩ噴涓哄噯銆?|
| `51`-`54` | 璺ㄥ嚱鏁拌皟鐢ㄩ摼銆?1 閫氬父鏄簩鍑芥暟閾?52 涓夊嚱鏁?53 鍥涘嚱鏁?54 浜斿嚱鏁?褰撶敤渚嬫媶鏂囦欢鏃?浼氬嚭鐜?`a/b/c/d/e` 鍚庣紑銆?|
| `61`-`68` | 璺ㄥ嚱鏁?+ 澶嶆潅鎺у埗娴併€?1-68 澶ч噺浠?`a/b` 涓ゆ枃浠跺嚭鐜?鍏蜂綋褰㈡€?鍥炶皟銆侀棿鎺ヨ皟鐢ㄣ€佸€奸┍鍔ㄧ殑鍒嗗彂绛?浠ュご娉ㄩ噴涓哄噯銆?|
| `72`-`74` | C++ 绫荤浉鍏崇殑璺ㄥ嚱鏁?/ 璺ㄦ枃浠舵祦鍙樹綋,鍧囦负 `.cpp`,甯歌 `a/b` 鎷嗗垎銆?|
| `81`-`84` | 铏氬嚱鏁拌皟鐢ㄦ祦鍙樹綋銆俙81` 涓?`82` 鍦?CWE476 涓綋鐜颁负鍥涚鏂囦欢: `_a.cpp`(椹卞姩)銆乣_bad.cpp`銆乣_goodB2G.cpp`銆乣_goodG2B.cpp`,鍒嗗埆鎵挎媴"鍧忔簮 + 鍧忔眹"銆?鍧忔簮 + 濂芥眹(鍘?null 鍖?"銆?濂芥簮 + 鍧忔眹"鐨勮鑹层€?|

> 娉?鍙樹綋缂栧彿鐨勬煇浜涙(濡?51-54)鍦ㄦ簮鐮佷腑琚繘涓€姝ョ粏鍒嗕负 `a/b/c/...`
> 瀛愭枃浠朵互鏋勯€犳洿娣辩殑璋冪敤閾俱€俙JulietTestRunner` 閫氳繃鍑芥暟鍚嶅墠缂€
> (涓嶄緷璧栧彉浣撶紪鍙?瀹氫綅 bad/good 鍑芥暟,鎵€浠ュ瓙鏂囦欢鎷嗗垎瀵硅鏁版病鏈夊奖鍝嶃€?

## 4. good/bad 鍑芥暟涓?TP/FP/FN/TN 鏄犲皠

姣忎釜 `.c` / `.cpp` 鏂囦欢閲岄兘鏈夊舰濡?

```
void CWE476_NULL_Pointer_Dereference__<cat>_<NN>_bad() { ... }
void CWE476_NULL_Pointer_Dereference__<cat>_<NN>_good() { ... }
static void good1() / goodB2G1() / goodG2B() / ... { ... }
```

鐨勫嚱鏁板畾涔夈€俙JulietTestRunner` 閫氳繃婧愮爜閲岀殑姝ｅ垯

```
(CWE476_NULL_Pointer_Dereference__[A-Za-z0-9_]+?)_(bad|good\w*)\(
```

鎵弿鍑烘墍鏈?bad / good 鍑芥暟鍚?骞舵妸鍧忎唬鐮佺粺涓€鏀剁撼鍦?`_bad` 涓€涓嚭鍙ｄ笅,
濂戒唬鐮佹敹绾冲湪 `_good*`(鍙兘澶氫釜,渚嬪 `goodB2G1`, `goodB2G2`, `goodG2B`)
鍚勫嚭鍙ｄ笅銆?

婧愭枃浠剁敤 `#ifndef OMITBAD` / `#ifndef OMITGOOD` 鎶婂潖/濂戒唬鐮佸潡闅斿紑,
纭繚缂栬瘧鏃跺彧淇濈暀涓€渚с€俙#ifdef INCLUDEMAIN` 鍧楅噷鐨?`main()` 鍦ㄦ墦鍖?
鍗曚釜鐢ㄤ緥璋冭瘯鏃舵墠浼氳鍚敤,姝ｅ紡鍥炲綊鏃朵笉杩涘叆鍒嗘瀽銆?

鍒ゆ柇鐭╅樀(JuliettestRunner 鐢ㄦ瀵规瘡涓枃浠舵墦鏍囩):

| 鏉′欢 | 鍒嗙被 |
|------|------|
| `_bad()` 涓嚦灏?1 鏉?finding | TP |
| `_good*()` 涓嚦灏?1 鏉?finding | FP |
| `_bad()` 瀹屽叏娌℃湁 finding | FN |
| `_good*()` 瀹屽叏娌℃湁 finding | TN |

娉ㄦ剰:姣忎釜鏂囦欢璁′负 1 涓?TP/FP/FN/TN,鑰屼笉鏄寜 finding 鏉℃暟璁?
璺ㄦ枃浠跺彉浣?`22a`/`22b`銆乣81a` + `81_bad` 绛?鐢?`JulietTestRunner`
鐙珛澶勭悊銆?

## 5. 褰撳墠 fathom-dfa 鎵弿娴佺▼

椹卞姩绫绘槸 `JulietTestRunner`,鍗曟祴鏂规硶鏄?`runAllJulietCwe476`,
浼唬鐮佹鎷涓?

1. 鍒楀嚭 `JULIET_ROOT` 涓嬫墍鏈?`.c` / `.cpp` 鏂囦欢骞舵寜鏂囦欢鍚嶆帓搴忋€?
2. 瀵规瘡涓枃浠?
   1. 璇诲彇婧愮爜,鐢ㄦ鍒欐壂鎻忓嚭鎵€鏈?`bad` / `good*` 鍑芥暟鍚嶃€?
      鑻ョ己澶?bad 鎴?good,鍒欒涓?`parseFail` 骞惰烦杩囥€?
   2. 閫氳繃 `TacBuilder` + `fathom-tac` 鐨?`TacDemo.parse` 鎶婃簮鐮?
      瑙ｆ瀽鍒?TAC IR銆俙TacBuilder` 鍦ㄨВ鏋?C/C++ 鏃堕渶瑕?`JULIET_SUPPORT`
      浣滀负澶存枃浠舵悳绱㈣矾寰?浠ヤ究璇嗗埆 `std_testcase.h` 涓殑杈呭姪绫诲瀷
      (`twoIntsStruct` 绛?銆?
   3. 鎶婄▼搴忔敞鍐岃繘 `InMemoryGlobalTACStore` 骞剁敤 `FindingReporter`
      鏀堕泦 finding銆?
   4. 鐢?`AnalysisEngine` + `DefaultCheckerRegistry.all()` 瑙﹀彂鏁村
      妫€鏌ュ櫒,鍖呮嫭 `NullPtrDereferenceChecker`銆?
   5. 鎸夊嚱鏁板悕鎶?finding 鏁扮疮鍔?鏍规嵁涓婇潰鐨勫垽鏂煩闃电粰褰撳墠鏂囦欢
      鎵?TP/FP/FN/TN,骞舵妸缁撴灉绱姞鍒?`perCat`(鎸夌被鍒?渚嬪
      `binary_if`, `char_22`)鍒嗙被妗堕噷銆?
3. 璺戝畬鍚庢妸澶辫触鐨勬枃浠跺悕 + 绫诲埆璁板綍鍒?`failures` 鍒楄〃,FP 鍗曠嫭
   璁板埌 `fpDetails` 鍒楄〃,浠ヤ究浜哄伐瀹氫綅銆?
4. 鎸変互涓嬪叕寮忚緭鍑烘眹鎬?

```
Precision = (TP + TN) / (TP + FP + FN + TN)  * 100%
Recall    = TP / (TP + FN)                   * 100%
```

娉ㄦ剰 `Precision` 鐢ㄧ殑鏄噯纭巼(accuracy)鐨勫彛寰?鍥犱负瀹冩妸 TN 涔熻鍏ヤ簡銆?
杩欐槸 JulietTestRunner 褰撳墠瀹炵幇鐨勫彛寰?涓嶈涓庣粡鍏镐俊鎭绱㈢殑
`Precision = TP / (TP + FP)` 娣锋穯銆?

椹卞姩杩樺唴缃簡 `dumpIrForBinaryIf()` 鍗曟祴,鍙墦鍗?`binary_if_01.c`
鐨?TAC IR,鐢ㄤ簬浜哄伐璋冭瘯婕忔姤銆?

## 6. 褰撳墠鍩虹嚎鎸囨爣

| 鎸囨爣 | 鍊?|
|------|----|
| Parsed     | 270 |
| TP         | 142 |
| FP         | 0  |
| FN         | 128 |
| Precision  | 76.3% |
| Recall     | 52.6% |

> 涓婅堪鏁版嵁鏄?`JulietTestRunner` 鏈€杩戜竴娆¤窇閫氬悗鐨勮緭鍑哄揩鐓с€?
> 浠讳綍鍚庣画浼樺寲鍦ㄥ仛鏁堟灉瀵规瘮鏃?蹇呴』鍩轰簬鍚屼竴浠?Juliet 鏁版嵁闆嗕笌鍚屼竴
> 鏉?Maven 鍛戒护銆?

涓昏婕忔姤绫诲埆(per-category 妗?:

| 绫诲埆      | TP | FN | 璇存槑 |
|-----------|----|----|------|
| `binary_if` | 0 | 18 | 鍏ㄥ憳婕忔姤,瑙佷笅鏂?|
| 鍏朵粬绫诲埆    | 142 | 110 | 鍚勭被鍙樹綋鐨勯浂鏁ｆ紡鎶?|

## 7. 褰撳墠涓昏婕忔姤绫诲埆:binary_if(0/18)

`binary_if` 涓€鏁寸粍 18 涓敤渚嬪叏鍐涜娌?鏍瑰洜鍦?C 婧愮爜鏈韩:

```c
if ((twoIntsStructPointer != NULL) & (twoIntsStructPointer->intOne == 5))
```

娉ㄦ剰涓棿鏄竴涓寜浣嶄笌 `&`,**涓嶆槸** 鐭矾涓?`&&`銆傚洜涓?`&` 涓や晶閮戒細琚眰鍊?
鍙充晶鐨?`twoIntsStructPointer->intOne` 鍗充究鍦?`pointer == NULL` 鏃朵篃浼氭墽琛?
浠庤€岃Е鍙戠┖鎸囬拡瑙ｅ紩鐢ㄣ€傚ソ浠ｇ爜 `good1()` 鐨勪慨澶嶅氨鏄妸瀹冩敼鎴?`&&`銆?

婕忔姤鍘熷洜:`NullPtrDereferenceChecker` 鐨?null-check 娑堥櫎鐩墠鍙湅
`Branch` 鏉′欢鏄惁涓?`p != 0` 鐨勭煭璺垽鏂?瀵规寜浣嶄笌鏋勬垚鐨勫鍚堟潯浠朵笉璇嗗埆,
浜庢槸鎶婂彸渚х殑 `ExtractValue` / `Load` 褰撴垚"宸茬粡琚畧鍗繃",鐩存帴鏀捐,
涔熷氨涓嶄細浜х敓 finding銆?

淇鏂瑰悜鍦ㄧ 9 鑺傚垪鍑恒€?

## 8. 甯歌璇勪及闄烽槺

1. **绫诲埆瀛楁鐨勬涔?*: `extractCategory` 鐢ㄦ枃浠跺悕鏈€鍚庝竴涓?`_` 涔嬪墠
   鐨勫瓙涓插仛绫诲埆,鎵€浠?`char_22a` 妗朵笅鍏跺疄浼氬悓鏃跺嚭鐜?`22a` 涓?`22b`
   涓や釜鏂囦欢;`81_bad.cpp` 浼氳惤鍏ュ悕涓?`81_bad` 鐨勬《,鑰屼笉鏄?`81`銆?
   鐪?per-category 妗舵椂瑕佹剰璇嗗埌杩欎竴鐐广€?
2. **璺ㄦ枃浠舵祦鍙樹綋**: `22a`/`22b`銆乣81a` + `81_bad` + `81_goodB2G` 绛?
   鏄€昏緫涓婄殑鍚屼竴涓敤渚嬭鎷嗘垚澶氭枃浠?`JulietTestRunner` 鍚勮嚜鐙珛
   璁?TP/FP/FN/TN銆傝繖鎰忓懗鐫€涓€涓法鏂囦欢娴佸彉浣撶殑"婕忔姤"浼氬湪涓や釜鏂囦欢鐨?
   妗堕噷閮藉嚭鐜?鍋?姣忎釜鐢ㄤ緥涓€浠?缁熻鏃堕渶瑕佸仛涓€娆″綊骞躲€?
3. **Baseline 涓嶅惈 SARIF/JSON 杈撳嚭**: 褰撳墠璇勪及鍙湁 stdout 鏂囨湰杈撳嚭銆?
   浠讳綍鎻愬埌"鍩虹嚎閲?SARIF/JSON 鎶ュ憡"鐨勮娉曢兘涓嶅噯纭€俙verify` 鍖呬笅
   鍙湁 `FindingReporter`,娌℃湁 `SarifReporter` / `JsonReporter` /
   `TextReporter`銆?
4. **Precision 鐨勫彛寰?*: 涓婇潰鐨?76.3% 鏄?accuracy 鍙ｅ緞(鍚?TN);
   涓嶆槸 `TP / (TP + FP)`銆傛眹鎶ユ寚鏍囨椂鍔″繀璇存槑鐢ㄧ殑鏄?JulietTestRunner
   鐨勫疄鐜板彛寰勩€?
5. **瑙ｆ瀽澶辫触涓庨潪娉曞彉浣?*: `.cpp` 鐢ㄤ緥闇€瑕?`TacBuilder` 瀹屾暣鏀寔 C++,
   `class_*` 涓?`33` 绯诲垪鐩墠鑳藉惁瑙ｆ瀽鍙栧喅浜?`fathom-tac` 瀵?C++ 鐨?
   瑕嗙洊銆傚嚭鐜?`parseFail++` 鏃?杩欎簺鏂囦欢鏃笉璁″叆 TP 涔熶笉璁″叆 FN,
   涓嶈鎶婂畠鐩存帴鎶樼畻杩涘彫鍥炵巼鍒嗘瘝銆?
6. **TAC IR 涓?`NULL` 鐨勮〃绀?*: `data = NULL;` 鍦?TAC 閲岄€氬父琚?
   lower 鎴?`data_1 = NULL_0`,鍏朵腑 `NULL_0` 鏄竴涓叏灞€甯搁噺 `TacVar`銆?
   `isNullSource` 宸茬粡鍦?v1.2.4 閫氳繃 `NULL`/`null` 鍛藉悕 + 鍗曡烦 def-use
   瑙ｆ瀽澶勭悊浜嗚繖绉嶆儏鍐?浣嗕换浣曞瀹冪殑浜轰负绠€鍖栭兘鍙兘璁╀竴绫荤敤渚嬮泦浣撶炕杞︺€?
7. **`good*` 鍑芥暟涓嶄細鍋?璐熷悜妫€鏌?**: TP=142,FN=128 鐨勪笉瀵圭О璇存槑
   妫€鏌ュ櫒澶т綋涓嶄細鎶婂ソ浠ｇ爜璇姤,浣嗕换浣曞紩鍏ユ柊鐨?姹囩偣妯″紡"鐨勫伐浣滈兘瑕?
   璀︽儠寮曞叆鏂扮殑 FP;浼樺寲鎸囨爣鏃朵笉瑕佸彧鐩?FN銆?

## 9. 鍚庣画浼樺寲鍏虫敞鐐?

鍥寸粫褰撳墠鍩虹嚎,鍚庣画宸ヤ綔寤鸿娌夸互涓嬫柟鍚戝睍寮€銆傛瘡鏉￠兘鏍囨敞浜嗗鍝潯鍩虹嚎
鎸囨爣鎴栧摢绫诲彉浣撹捣浣滅敤銆?

### 9.1 浣嶈繍绠?`&` 鐨勯潪鐭矾璇箟

- 鐩爣:娑堢伃 `binary_if` 鐨?18 涓?FN銆?
- 鎬濊矾:鎵╁睍 `extractNonNullFromCheck`,璇嗗埆 `BinaryOp(BITAND, ...)`
  褰㈠紡鏋勬垚鐨勫鍚堟潯浠?鍙妸 `Branch` 鏉′欢涓?*鏄惧紡甯︾煭璺?`&&`**(鍦?TAC
  閲岃〃鐜颁负 `LogicalAnd`)鐨勫鍚堟潯浠惰浣滃畧鍗?瀵规寜浣?`&` 涓€寰嬩笉鍋?
  浠讳綍 null-guard 鍋囪銆?
- 楠岃瘉:璺戝畬 `binary_if` 妗舵湡鏈?TP=18 FN=0,涓斾笉鐮村潖鍏朵粬妗剁殑 TP/FN
  涓庢暣浣?FP=0銆?

### 9.2 璺ㄥ嚱鏁版祦鍙樹綋(21/22/51-54/61-68)

- 鐩爣:琛ラ綈 interprocedural 娴佸垎鏋愩€?
- 鐜扮姸:`NullPtrDereferenceChecker` v1.2.2 宸茬粡鑳借瘑鍒?璋冪敤鑰呮妸 NULL
  浼犲叆"杩欑绠€鍗曟儏鍐?`call_with_condition`),浣嗗彧瑕嗙洊鍚屼竴涓?TU 鍐?
  鐨勭洿鎺?`Call`銆?
- 寰呰ˉ:
  - 璺ㄦ枃浠?`22a`/`22b`,`81a` + `81_bad.cpp` 绛夋媶鍒?閫氳繃
    `GlobalCallGraph` + `GlobalTACStore` 璺?TU 鍙?callee 浣撱€?
  - 51-54 澶氬眰璋冪敤閾鹃渶瑕佸嚱鏁版憳瑕佺紦瀛?瑙?9.5)銆?
  - 61-68 涓?浠ュ叏灞€鍙橀噺椹卞姩鎺у埗娴?鐨勫舰鎬?鍙傝€?`char_22_badGlobal`)
    闇€瑕佹妸鍏ㄥ眬鍙橀噺涔熺撼鍏?null 鐘舵€佷紶鎾€?
- 鎸囨爣:鐩爣鏄 `22` 绯诲垪(浠ュ強 `61-68` 涓墍鏈夋媶 `a/b` 鐨勫彉浣?
  鐨?TP 浠庡綋鍓嶆按骞冲線涓婃姮;FP 蹇呴』缁х画缁存寔 0銆?

### 9.3 null-check 瀹堝崼璇嗗埆

- 鐩爣:璁?`deref_after_check` 涓?`null_check_after_deref` 涓や釜鍒嗙被
  妗朵笉鍐嶈繃搴︿繚瀹堟垨杩囧害婵€杩涖€?
- 鐜扮姸:`safeByBlock` 璧扮殑鏄崟璺?`Branch` 鏉′欢 + 鍗曡烦 def-use 瑙ｆ瀽銆?
  瀵逛互涓嬪舰鎬佽瘑鍒笉鍒?
  - `p` 缁忚繃 `Assign`/`Cast`/`GEP` 鍚庡啀姣旇緝銆?
  - 澶氬眰宓屽 `if`銆?
  - 閫氳繃瀹忔垨鍐呰仈鍑芥暟灞曞紑鍚庣殑瀹堝崼銆?
- 鎬濊矾:鎶婂畧鍗瘑鍒粠鍗曡烦鎵╁睍鍒?def-use 閾句笂鐨勫璺充紶鎾?鎴栨崲鐢?
  鐜版湁鐨?`analysis.SparseReachingDefinitions` 鍦ㄥ潡鍏ュ彛鍋?may-null
  姹傚弽銆?

### 9.4 鍒悕涓庤祴鍊间紶鎾?

- 鐩爣:瑕嗙洊 `struct_*` / `class_*` / `int_*` 涓€氳繃缁撴瀯浣撴垚鍛樻垨
  寮曠敤鍒悕闂存帴寰楀埌 NULL 鐨勭敤渚嬨€?
- 鐜扮姸:`isNullSource` 宸茬粡澶勭悊浜?`Assign`銆乣Cast`銆乣GEP`銆乣Load` 鐨?
  涓€璺?def-use銆備絾璺ㄦ寚閽堥摼(`p = q; q = NULL; *p;`)鍜屽埆鍚嶈祴鍊?
  (`*p = NULL; ...; *p;`)杩樻病瑕嗙洊銆?
- 鎬濊矾:澶嶇敤 `SparseReachingDefinitions` 鐨?def-use 閾?鎶?
  `Load` / `Store` 涓婄殑鍒悕绾冲叆浼犳挱;瀵?GEP 閾惧仛澶氳烦杩借釜銆?

### 9.5 鍑芥暟鎽樿

- 鐩爣:鏀拺 9.2 鐨勮法鍑芥暟娴佸垎鏋?閬垮厤姣忔閬囧埌 callee 閮介噸鍋氬叏閲?
  鍒嗘瀽銆?
- 鐜扮姸:`isBodyReturnZero` 鍙瘑鍒?鏁翠釜鍑芥暟鍙湁涓€涓?`return 0;`"
  鐨勬渶绠€褰㈡€併€?
- 寰呰ˉ:
  - 瀵?`if/else` 鍒嗘敮鍧囪繑鍥?`NULL` 鐨勫嚱鏁拌繑鍥?NULL 鎽樿銆?
  - 瀵瑰甫 `void func(int* p)` 褰㈠弬鐨勫嚱鏁?鍩轰簬褰㈠弬鐢熸垚
    "鑻ュ疄鍙傚彲鑳戒负 NULL,鍒?p 鍦?callee 鍐呭彲鑳戒负 NULL"鐨勬憳瑕併€?
  - 鍦?`GlobalCallGraph` 涓婂仛 memo,鎶婃憳瑕佺紦瀛樺埌 `GlobalTACStore`
    鎴栫嫭绔嬬殑 `FunctionSummaryCache`銆?

### 9.6 瑙ｅ紩鐢ㄦ眹鐐瑰缓妯?

- 鐩爣:璁╂眹鐐规ā鍨嬩笉鍐嶅彧瑕嗙洊 `Load` / `Store` / `ExtractValue` 涓夌
  IR 鑺傜偣,鍑忓皯"浠ｇ爜鐪嬩笂鍘绘槑鏄炬湁 NPD 浣?checker 涓嶆姤"鐨勬紡鎶ャ€?
- 鐜扮姸:`initState` 鍙湪 `Load` / `Store` / `ExtractValue` 涓婃寕
  `PointerUse`銆傚叾浠栧彲鑳借Е鍙?NPD 鐨勫舰鎬?濡傛煇浜?`Call`/`Invoke`
  鐨勫疄鍙傛眰鍊笺€乣InsertValue`銆佽嚜瀹氫箟鎿嶄綔绗︾殑闅愬紡 this 瑙ｅ紩鐢?鍦?
  TAC IR 鍑虹幇鏃朵笉浼氳璇嗗埆銆?
- 鎬濊矾:涓烘眹鐐瑰畾涔変竴涓竻鏅扮殑 `PointerSink` 鎺ュ彛,璁╂墍鏈?璇?鍐?
  TacVar 浣滀负鍦板潃"鐨勬寚浠ょ粺涓€鎸傝浇;鍚屾椂鍜?`OutOfBoundsChecker`
  鍏变韩涓€浠?鍦板潃绫诲瀷绛涢€?閫昏緫,閬垮厤閲嶅鍒ゅ畾銆
