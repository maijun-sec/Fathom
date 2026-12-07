# Juliet baseline (run 0) — captured 2026-07-13 23:35:38

Runner | TP | FP | FN | TN | Precision | Recall | Errors
-------|---:|---:|---:|---:|---:|---:|---:
JulietTestRunner (CWE476 etc.) | 328 | 10 | 51 | 369 | 92.0% | 86.5% | 758
JulietTestRunnerCwe114 | 4 | 0 | 692 | 696 | 50.3% | 0.6% | 1392
JulietTestRunnerCwe121 | 326 | 22 | 5733 | 6037 | 52.5% | 5.4% | 12118
JulietTestRunnerCwe122 | 217 | 12 | 3682 | 3887 | 52.6% | 5.6% | 7798
JulietTestRunnerCwe124 | 75 | 6 | 1893 | 1962 | 51.8% | 3.8% | 3936
JulietTestRunnerCwe126 | 0 | 0 | 1428 | 1428 | 50.0% | 0.0% | 2856
JulietTestRunnerCwe127 | 75 | 6 | 1893 | 1962 | 51.8% | 3.8% | 3936
JulietTestRunnerCwe134 | 356 | 50 | 3124 | 3430 | 54.4% | 10.2% | 6960
JulietTestRunnerCwe190 | 565 | 48 | 4583 | 5100 | 55.0% | 11.0% | 10296
JulietTestRunnerCwe191 | 702 | 36 | 3228 | 3894 | 58.5% | 17.9% | 7860
JulietTestRunnerCwe23 | 0 | 0 | 100 | 100 | 50.0% | 0.0% | 200
JulietTestRunnerCwe242 | 18 | 0 | 0 | 18 | 100.0% | 100.0% | 36
JulietTestRunnerCwe252 | 60 | 0 | 570 | 630 | 54.8% | 9.5% | 1260
JulietTestRunnerCwe253 | 60 | 0 | 624 | 684 | 54.4% | 8.8% | 1368
JulietTestRunnerCwe259 | 2 | 0 | 114 | 116 | 50.9% | 1.7% | 232
JulietTestRunnerCwe321 | 0 | 0 | 116 | 116 | 50.0% | 0.0% | 232
JulietTestRunnerCwe327 | 0 | 0 | 54 | 54 | 50.0% | 0.0% | 108
JulietTestRunnerCwe328 | 0 | 0 | 54 | 54 | 50.0% | 0.0% | 108
JulietTestRunnerCwe338 | 18 | 0 | 0 | 18 | 100.0% | 100.0% | 36
JulietTestRunnerCwe36 | 0 | 0 | 100 | 100 | 50.0% | 0.0% | 200
JulietTestRunnerCwe369 | 468 | 36 | 576 | 1008 | 70.7% | 44.8% | 2088
JulietTestRunnerCwe401 | 1042 | 0 | 240 | 1282 | 90.6% | 81.3% | 2564
JulietTestRunnerCwe404 | 40 | 0 | 424 | 464 | 54.3% | 8.6% | 928
JulietTestRunnerCwe415 | 270 | 12 | 106 | 364 | 84.3% | 71.8% | 752
JulietTestRunnerCwe416 | 129 | 0 | 21 | 150 | 93.0% | 86.0% | 300
JulietTestRunnerCwe457 | 292 | 0 | 324 | 616 | 73.7% | 47.4% | 1232
JulietTestRunnerCwe562 | 0 | 0 | 2 | 2 | 50.0% | 0.0% | 4
JulietTestRunnerCwe590 | 240 | 0 | 727 | 967 | 62.4% | 24.8% | 1934
JulietTestRunnerCwe665 | 12 | 8 | 220 | 224 | 50.9% | 5.2% | 464
JulietTestRunnerCwe680 | 0 | 0 | 360 | 360 | 50.0% | 0.0% | 720
JulietTestRunnerCwe761 | 0 | 0 | 696 | 696 | 50.0% | 0.0% | 1392
JulietTestRunnerCwe78 | 406 | 40 | 5394 | 5760 | 53.2% | 7.0% | 11600
JulietTestRunnerCwe789 | 0 | 0 | 600 | 600 | 50.0% | 0.0% | 1200
JulietTestRunnerCwe90 | 4 | 0 | 576 | 580 | 50.3% | 0.7% | 1160
TOTAL | 5709 | 286 | 38305 | 43728 | 56.16% (P) | 12.97% (R) | 38591

Top-5 worst (by FP+FN):
  1. CWE121 Stack BOF        | 326 / 22 / 5733 | P=52.5% R=5.4%  | ERR=5755
  2. CWE78  OS Cmd Injection | 406 / 40 / 5394 | P=53.2% R=7.0%  | ERR=5434
  3. CWE190 Int Overflow     | 565 / 48 / 4583 | P=55.0% R=11.0% | ERR=4631
  4. CWE122 Heap BOF         | 217 / 12 / 3682 | P=52.6% R=5.6%  | ERR=3694
  5. CWE191 Int Underflow    | 702 / 36 / 3228 | P=58.5% R=17.9% | ERR=3264
