# Round 9 (2026-07-15): Case-sensitive sink-family match + LoadLibrary

## Goal
Recover CWE-114 Process Control coverage (4 TP / 0.6% recall
baseline) where the canonical sink is `LoadLibraryA(data)` and
the rest of the family are similar LoadLibrary/GetModuleHandle
variants. The change has two pieces:

1. **Sink-family match was case-sensitive** — the entry
   `LoadLibraryA` (mixed case) in the properties file was never
   matched because `matchesAnyPrefix` lowercased the callee name
   but compared against the original-case family entry. The
   existing case-sensitive `equals(f)` also silently dropped every
   other mixed-case sink (`CreateProcess`, `ShellExecute`,
   `WinExec`, etc.) — they were appearing to fire only because the
   lowercased callee happens to equal the lowercase entries.

2. **LoadLibrary family was missing from `taint.sinks`** — added
   `LoadLibrary`, `LoadLibraryA`, `LoadLibraryW`, `LoadLibraryEx`,
   `LoadLibraryExA`, `LoadLibraryExW`, `GetProcAddress`,
   `GetModuleHandle`, `GetModuleHandleA`, `GetModuleHandleW`.

## Changes
- `TaintChecker.matchesAnyPrefix`: case-insensitive comparison
  via `f.toLowerCase(Locale.ROOT)` (only the prefix string, the
  callee is already lowercased)
- `sink-families.properties`: added the LoadLibrary/GetModuleHandle
  family to `taint.sinks`

## Verification
- Unit tests: 16/16 passing
- CWE114: 4 -> 150 (+146 TP), Recall 0.6% -> 21.6%
- 0 new FP
- TOTAL: 10302 -> 10448 (+146)

## Safety
- The case-insensitive fix is a strict superset of the previous
  behaviour: every entry that matched before still matches
  (lowercased comparison finds what strict equality found), and
  mixed-case entries now also match. No risk of over-matching
  beyond the previously broken case.
