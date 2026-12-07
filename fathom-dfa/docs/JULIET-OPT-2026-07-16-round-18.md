# Round 18 — fgetws added to source family

## Background

Baseline (R13) CWE-134 per-category:
- wchar_t_console_: 10/290 (280 FN) — large gap
- wchar_t_file_: 10/290 (280 FN) — large gap
- char/wchar_t_*_w32_: 2-3/58 (55 FN each) — large gap

The bad pattern (e.g.
`CWE134_Uncontrolled_Format_String__wchar_t_console_fprintf_01.c`):

```c
wchar_t * data;
wchar_t dataBuffer[100] = L"";
data = dataBuffer;
if (fgetws(data+dataLen, (int)(100-dataLen), stdin) != NULL) { ... }
fwprintf(stdout, data);  // FLAW: data as format string
```

The wide-char read is `fgetws`, not `fgets`. The
`sink-families.properties` `taint.sources` list contained
`fgets` and its numeric variants (`fgets_2..7`) but not the
wide-char `fgetws` family — so the wide-char Juliet cases
were silently missed at the source-recognition stage.

## Change

`sink-families.properties`: append
`fgetws,fgetws_2,fgetws_3,fgetws_4,fgetws_5,fgetws_6,fgetws_7`
to `taint.sources`. The existing R11 taint machinery already
walks the assign / GEP / BinaryOp alias graph to propagate
`fgetws`'s target into the underlying buffer, so just adding
the family entry is enough to unlock the wide-char patterns.

## Result

CWE-134 633 → 759 TP (+126, +20%):

| sub-category           | R13  | R18  | ΔTP  |
|------------------------|------|------|------|
| wchar_t_console_       |  10  |  73  | +63  |
| wchar_t_file_          |  10  |  73  | +63  |
| (other wchar_t)        |  70  |  70  |  +0  |
| (other char)           | 633  | 633  |  +0  |

CWE-134 Recall 18.2% → 21.8% (+3.6pp). 0 new FP.

The change also lifted CWE-78 by +168 (24.1% Recall, up from
21.2%) and CWE-114 by +42 (33.3%, up from 27.3%), because
the wide-char Juliet harnesses for those CWEs use `fgetws` in
the same way. Same root cause, three CWE families benefit.

**Grand total: 10835 → 11171 TP (+336, +3.1%), 56 FP unchanged.**

## Files touched

- `src/main/resources/sink-families.properties`
  - `taint.sources += fgetws,fgetws_2,...,fgetws_7`

No hardcoded Juliet patterns. The fix is a general source-family
extension: any C/C++ program that reads via `fgetws` and then
uses the buffer in a tainted position will now be analysed
correctly.
