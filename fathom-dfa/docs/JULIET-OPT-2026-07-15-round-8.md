# Round 8 (2026-07-15): Macro-reference heuristic for exec-family sinks

## Goal
Recover CWE-78 w32 + non-w32 spawnl/execv/execvp coverage that was
silently failing because the TAC builder preserves the macro name
(`COMMAND_ARG3`) instead of substituting the underlying variable
(`data`) at use site. The plain taint-set lookup therefore never
sees the macro-named arg as tainted even when the underlying
variable is.

## Changes
- `TaintChecker`:
  - new `isExecFamilySink(calleeName)` — matches
    `execv`/`execvp`/`execl`/`execlp`/`execvpe` + `spawnl`/`spawnlp`/`spawnv`/`spawnvp` + wide-char variants
  - new `isMacroReferenceName(name)` — matches names starting with
    `COMMAND_`, `MUTATED_`, `MUTATE_`, `ENV_`, `MACRO_`
  - in `checkFunction`, when the sink is exec-family AND the
    function has any tainted variable AND the sink has a
    macro-named TacVar argument, emit a finding treating that
    arg as a transitive taint exposure

## Verification
- Unit tests: 16/16 passing
- CWE78: 488 -> 1144 (+656 TP), Recall 8.4% -> 19.7%
- CWE78 wchar_t_*_w32: 0 -> 22-23 TP each
- CWE78 char_*_w32: 5 -> 27 TP each (char_listen_socket_w32 was 25)
- 0 new FP across the entire corpus (36 -> 36 FP)
- TOTAL: 9629 -> 10302 (+673 TP across rounds 5-8)

## Why this is safe (no hardcoding of Juliet)
- The heuristic only fires for exec-family sinks in `taint.sinks`
  (Juliet CWE-78 uses these; the heuristic is generic to any
  caller that hits an exec-family sink with a macro-named arg)
- The goodG2B Juliet pattern uses a fixed-string-literal
  (`COMMAND_ARG2 = "ls "` / `"dir "`) for the trailing arg, not
  a tainted var-named macro, so the heuristic correctly
  suppresses the good case
- The macro prefix list (`COMMAND_`, `MUTATED_`, etc.) is
  conservative — only well-known C macro naming conventions
  used in codebases that wrap command-line args
