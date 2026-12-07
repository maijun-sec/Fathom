# 鍦ㄥ綋鍓?Windows 鐜鎵嬪姩瀹夎 Z3 4.13.4 缁?fathom-dfa

## 鑳屾櫙

`fathom-dfa` 鐨?Z3 闆嗘垚閫氳繃鍙嶅皠璋冪敤 `com.microsoft.z3.Context` 鐨勫疄渚嬫柟娉曪紙`MkBV / MkSolver / MkEq / MkBVULT / MkNot` 绛夛級锛寊3 jar 涓嶅彲鐢ㄦ椂 `Z3Solver.probeAvailable()` 杩斿洖 `false`锛屾暣涓紩鎿庤蛋 `LocalSolver` fallback 璺緞銆?

鏈粨搴撳綋鍓?*娌℃湁鎶?z3 鍒椾负纭緷璧?*鈥斺€旇繖鏄湁鎰忎负涔嬶紝閬垮厤鍦?z3 jar 鎷夸笉鍒扮殑 CI 鐜閲岀紪璇戝け璐ャ€傛妸 z3 瑁呬笂鍗冲彲璁?Fathom-dfa 鐪熸璺?z3 璺緞銆?

## 涓夌瑁呮硶锛堜换閫夊叾涓€鍗冲彲锛?

### 鏂规 1锛氫粠 GitHub releases 涓嬭浇 z3-4.13.4-x64-win.zip锛堟帹鑽愶級

```
https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-win.zip
```

瑙ｅ寘鍚庨噷闈㈠惈锛?
- `bin/Microsoft.Z3.dll` 鈥?Windows native
- `lib/com.microsoft.z3.jar` 鈥?Java binding
- `lib/Microsoft.Z3.deps.json` 鈥?渚濊禆鎻忚堪

鐢?`mvn install:install-file` 鎶?jar 瑁呰繘鏈湴 repo锛坅liyun / central 閮芥病鏈夎繖涓?jar锛屽繀椤绘墜鍔級锛?

```bash
mvn install:install-file -Dfile=lib/com.microsoft.z3.jar -DgroupId=com.microsoft.z3 -DartifactId=z3 -Dversion=4.13.4 -Dpackaging=jar
```

娉ㄦ剰锛氳繍琛屾椂杩橀渶瑕佹妸 `bin/Microsoft.Z3.dll` 鎷峰埌 `java.library.path`锛坄PATH` 鍖呭惈 z3 bin 鐩綍锛屾垨鍦?JVM 鍚姩鏃?`-Djava.library.path=D:\tools\z3-4.13.4-x64-win\bin`锛夈€?

鏈€鍚庡湪 `fathom-dfa/pom.xml` 鍔犱緷璧栵細

```xml
<dependency>
  <groupId>com.microsoft.z3</groupId>
  <artifactId>z3</artifactId>
  <version>4.13.4</version>
</dependency>
```

`mvn -pl fathom-dfa test-compile` 閫氳繃鍚庯紝`Z3SolverTest` 涓嶅啀 skip锛沗mvn -pl fathom-dfa -Dtest=JulietTestRunner test` 鐪嬪埌鐪熸鐨?Z3 璺緞銆?

### 鏂规 2锛歾3-turnkey锛堟洿鐪佷簨锛屽崟涓€ jar锛?

z3-turnkey 鏄?community 缁存姢鐨?jar + native 鍏ㄦ墦鍖?鐗堟湰锛?*涓嶉渶瑕?*鍗曠嫭鎷?native dll銆備笅杞斤細

```
https://github.com/sergey-melnychuk/z3-turnkey/releases
```

涓嬭浇 `z3-turnkey-1.0.0.jar`锛堣嚜甯?win-x64 native锛夛細

```bash
mvn install:install-file -Dfile=z3-turnkey-1.0.0.jar -DgroupId>com.github.sergey-melnychuk -DartifactId=z3-turnkey -Dversion=1.0.0 -Dpackaging=jar
```

鐒跺悗 `Z3Solver` 鐨勫弽灏勪唬鐮佷粛鐒堕€傜敤锛坄com.microsoft.z3.Context` 鍦?turnkey jar 閲屼篃鍙敤锛夈€?

### 鏂规 3锛氭崲鐢?CVC5 / SMTInterpol

濡傛灉 z3 鍦?Windows + 闀滃儚鐜閮芥嬁涓嶅埌锛屽彲浠ユ敼鐢?SMT solver锛?

- **SMTInterpol**锛堢函 Java锛屽紑婧愶紝jar 鍦?Maven Central锛夛細
  - `edu.kit:it.smtinterpol:smtinterpol`
  - API 鏄?Java 椋庢牸 `SMTSolver`锛屼笉鏄?z3 鐨勫弽 SMT 椋庢牸锛涙敼鍐?`Z3Solver` 鍐呴儴瀵规崲 API锛屽伐浣滈噺澶х害 1-2 澶┿€?
- **CVC5**锛歝vc5 鍦?Maven Central 杩樻病鏈夊畼鏂圭殑 Java binding锛坄io.github.cvc5:cvc5` 鏄?community 缁存姢锛夛紝API 涓?z3 鎺ヨ繎锛屼絾 `Context` 涓嶆槸 z3 閭ｇ reflection-friendly 璁捐銆?

## 鎬庝箞楠岃瘉瑁呬笂鍚庣湡鐨勬湁鐢?

1. 璺?`mvn -pl fathom-dfa -Dtest=Z3SolverTest test`锛?
   - 瑁呬笂鍚?`Z3Solver.isAvailable()` 杩?`true`锛宍probeAvailable()` 涓嶅啀 skip銆?
2. 璺?`mvn -pl fathom-dfa -Dtest=JulietTestRunner test`锛?
   - CWE-476 `unknown` 绫诲埆鐨?120 涓?goodB2G FP 搴斿綋涓嬮檷鍒版帴杩?0銆?
   - 鏁翠綋 Precision 搴斿綋浠?50% 鍗囧埌鎺ヨ繎 100%锛堝洜涓?FP=0 淇濈暀 TP=234锛夈€?
3. 鐪?`target/surefire-reports/TEST-juliet.checkers.org.fathom.dfa.JulietTestRunner.xml`锛?
   - `TP / FP / FN` 琛屼笌 z3 瑁呬笂涔嬪墠涓嶅悓銆?

## 褰撳墠 LocalSolver 璺緞涓嬩笉鑳借鐩栫殑 Juliet FP 鍦烘櫙

濡傛灉 z3 瑁呬笉涓婏紝浠嶇劧鏈変互涓?LocalSolver 璺緞闄愬埗锛?
- `unknown` 绫诲埆鐨?120 涓?goodB2G FP锛歚LocalSolver` 涓嶈兘璺ㄧ嫭绔嬪彉閲忚瘉鏄?UNSAT锛坄data == 0 鈭?goodB2GGlobal == 0` 鍦?BV32 閲屾槸鐪熷彲婊¤冻鐨勶級銆?
- 瑕佹秷鎺夎繖閮ㄥ垎 FP锛?*蹇呴』**鐪?z3 璺緞銆?
- `binary_` / `deref_after_` / `null_check_after_` 鐨?18 涓?FP 鏉ヨ嚜 `safeByBlock` 鎶?`p` 鍔犺繘 safe锛屼絾 BITAND 澶嶅悎鏉′欢锛坄if (p != 0) & (p->x == 5)`锛変笉璇ヨ浣?short-circuit guard鈥斺€旈渶瑕佸湪 `SafeVarAnalysis.extractNonNullFromCheck` 鎷掔粷 BITAND 妯″紡锛坴2.6 宸茶褰?鏁呮剰涓嶆帴鍙?BITAND"浣嗗疄闄呬粛鐒舵帴鍙楋紝杩欐槸鍙︿竴涓嫭绔?bug锛岄渶瑕佸悗缁慨锛夈€?

## 鎬荤粨

浠ｇ爜渚э紙`Z3Solver` / `TacToZ3` / `SymbolicInterpreter` / `LocalSolver`锛夊凡缁忎负鐪?z3 璺緞鍑嗗濂斤紱褰撳墠缂虹殑鏄?z3 jar 瑁呭叆鏈湴 Maven repo + 鎶?native dll 鏀捐繘 `java.library.path`銆?
